//! Talks to the authoritative server: TXT lookups and signed UPDATEs, over
//! classic DNS-over-TCP or DNS-over-HTTPS (RFC 8484).

use crate::wire::{self, Key, Op, Res};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub enum Transport {
    Tcp(String),
    Doh { agent: ureq::Agent, url: String },
}

impl Transport {
    /// `tcp://host:port`, or an `http(s)://` DoH endpoint.
    pub fn parse(spec: &str) -> Res<Transport> {
        if let Some(addr) = spec.strip_prefix("tcp://") {
            Ok(Transport::Tcp(addr.to_string()))
        } else if spec.starts_with("https://") || spec.starts_with("http://") {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(30))
                .max_idle_connections_per_host(32)
                .build();
            Ok(Transport::Doh { agent, url: spec.to_string() })
        } else {
            Err(format!("server must be tcp://host:port or an https:// DoH URL, got {spec}").into())
        }
    }

    fn exchange_once(&self, msg: &[u8]) -> Res<Vec<u8>> {
        match self {
            Transport::Tcp(addr) => {
                let sock = addr.to_socket_addrs()?.next().ok_or("cannot resolve server")?;
                let mut s = TcpStream::connect_timeout(&sock, Duration::from_secs(10))?;
                s.set_read_timeout(Some(Duration::from_secs(30)))?;
                s.set_nodelay(true)?;
                let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(msg);
                s.write_all(&framed)?;
                let mut len = [0u8; 2];
                s.read_exact(&mut len)?;
                let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut resp)?;
                Ok(resp)
            }
            Transport::Doh { agent, url } => {
                let r = agent
                    .post(url)
                    .set("content-type", "application/dns-message")
                    .set("accept", "application/dns-message")
                    .send_bytes(msg)?;
                let mut resp = Vec::new();
                r.into_reader().take(70_000).read_to_end(&mut resp)?;
                Ok(resp)
            }
        }
    }

    /// One request/response, retried a few times on transport errors.
    pub fn exchange(&self, msg: &[u8]) -> Res<Vec<u8>> {
        let mut last = None;
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(250 << attempt));
            }
            match self.exchange_once(msg) {
                Ok(r) => return Ok(r),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap())
    }
}

pub struct Client {
    pub transport: Transport,
    pub zone: String,
    pub key: Option<Key>,
    next_id: AtomicU16,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Client {
    pub fn new(transport: Transport, zone: &str, key: Option<Key>) -> Client {
        let seed = (now() as u16) ^ (std::process::id() as u16);
        Client { transport, zone: zone.to_string(), key, next_id: AtomicU16::new(seed) }
    }

    fn id(&self) -> u16 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the TXT payload at `name`, or None if the name has no TXT.
    pub fn query_txt(&self, name: &str) -> Res<Option<Vec<u8>>> {
        let id = self.id();
        let resp = self.transport.exchange(&wire::build_query(id, name, wire::T_TXT)?)?;
        let msg = wire::parse(&resp)?;
        if msg.id != id {
            return Err("response id mismatch".into());
        }
        match msg.rcode() {
            0 | 3 => {}
            rc => return Err(format!("query {name}: {}", wire::rcode_name(rc)).into()),
        }
        let mut wanted = String::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            wanted.push_str(&label.to_ascii_lowercase());
            wanted.push('.');
        }
        for rr in &msg.rrs {
            if rr.section == 1 && rr.rtype == wire::T_TXT && rr.name == wanted {
                return Ok(Some(wire::txt_decode(&rr.rdata)?));
            }
        }
        Ok(None)
    }

    /// The zone's SOA serial, which the server bumps on every effective update.
    pub fn soa_serial(&self) -> Res<u32> {
        let id = self.id();
        let resp = self.transport.exchange(&wire::build_query(id, &self.zone, wire::T_SOA)?)?;
        let msg = wire::parse(&resp)?;
        let soa = msg
            .rrs
            .iter()
            .find(|rr| rr.section == 1 && rr.rtype == wire::T_SOA)
            .ok_or(format!("no SOA for {}", self.zone))?;
        // SOA rdata ends with five 32-bit fields; the serial is the first.
        let tail = soa.rdata.len().checked_sub(20).ok_or("short SOA")?;
        Ok(u32::from_be_bytes(soa.rdata[tail..tail + 4].try_into().unwrap()))
    }

    /// Send one UPDATE, signed with TSIG, and check the signed response.
    pub fn update(&self, ops: &[Op]) -> Res<()> {
        let id = self.id();
        let mut req = wire::build_update(id, &self.zone, ops)?;
        let mac = match &self.key {
            Some(key) => Some(wire::tsig_sign(&mut req, key, now())?),
            None => None,
        };
        let resp = self.transport.exchange(&req)?;
        let msg = wire::parse(&resp)?;
        if msg.id != id {
            return Err("response id mismatch".into());
        }
        if msg.rcode() != 0 {
            return Err(format!("update refused: {}", wire::rcode_name(msg.rcode())).into());
        }
        if let (Some(key), Some(mac)) = (&self.key, mac) {
            wire::tsig_verify(&resp, &msg, key, &mac, now())?;
        }
        Ok(())
    }
}
