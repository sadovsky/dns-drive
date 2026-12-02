mod client;
mod disk;
mod nbd;
mod wire;

use base64::Engine;
use client::{Client, Transport};
use disk::Disk;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use wire::{Key, Res};

const USAGE: &str = "\
dnsdrive: a block device stored in DNS TXT records, written with RFC 2136 UPDATE

  dnsdrive push   --server S --zone Z [--disk root] [--key NAME:SECRET] [--chunk 16384] IMAGE
  dnsdrive pull   --server S --zone Z [--disk root] OUT
  dnsdrive attach --server S --zone Z [--disk root] [--key NAME:SECRET] /dev/nbd0
  dnsdrive put    --server S --zone Z --name N [--key NAME:SECRET] [--parts BYTES] FILE
                  (whole file in one TXT record, or split across p0.N, p1.N, ...)
  dnsdrive get    --server S --name N OUT
  dnsdrive serial --server S --zone Z      (print the zone's SOA serial)
  dnsdrive proxy  --server S [--listen 127.0.0.1:5353]

S is tcp://host:port (classic DNS over TCP) or an https:// DoH endpoint.
SECRET is the base64 TSIG secret (hmac-sha256); it can also come from $DNSDRIVE_KEY.";

struct Args {
    opts: HashMap<String, String>,
    rest: Vec<String>,
}

impl Args {
    fn get(&self, k: &str) -> Res<&str> {
        self.opts.get(k).map(String::as_str).ok_or(format!("missing --{k}\n\n{USAGE}").into())
    }
    fn or<'a>(&'a self, k: &str, default: &'a str) -> &'a str {
        self.opts.get(k).map(String::as_str).unwrap_or(default)
    }
    fn client(&self) -> Res<Client> {
        let key = self.opts.get("key").cloned().or_else(|| std::env::var("DNSDRIVE_KEY").ok());
        let key = match key {
            None => None,
            Some(k) => {
                let (name, secret) = k.split_once(':').ok_or("--key must be NAME:BASE64SECRET")?;
                let secret = base64::engine::general_purpose::STANDARD.decode(secret.trim())?;
                Some(Key { name: name.to_string(), secret })
            }
        };
        Ok(Client::new(Transport::parse(self.get("server")?)?, self.get("zone")?, key))
    }
}

/// Run `work(i)` for every i in 0..n on `threads` threads; stop on first error.
fn parallel(n: u64, threads: usize, work: impl Fn(u64) -> Res<()> + Sync) -> Res<()> {
    let next = AtomicU64::new(0);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n || failed.lock().unwrap().is_some() {
                    return;
                }
                if let Err(e) = work(i) {
                    failed.lock().unwrap().get_or_insert(e.to_string());
                }
            });
        }
    });
    match failed.into_inner().unwrap() {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

fn push(args: &Args) -> Res<()> {
    let path = args.rest.first().ok_or(USAGE)?;
    let chunk: usize = args.or("chunk", "16384").parse()?;
    let mut image = std::fs::read(path)?;
    image.resize(image.len().div_ceil(chunk.max(4096)) * chunk.max(4096), 0);
    if chunk % 4096 != 0 || image.len() % chunk != 0 {
        return Err("chunk size must be a multiple of 4096".into());
    }
    let disk = Disk::new(args.client()?, args.or("disk", "root"), image.len() as u64, chunk);
    let zeros = Mutex::new(Vec::new());
    let started = std::time::Instant::now();
    parallel(disk.chunks(), 16, |i| {
        let data = &image[i as usize * chunk..(i as usize + 1) * chunk];
        if data.iter().all(|b| *b == 0) {
            zeros.lock().unwrap().push(i);
            Ok(())
        } else {
            disk.store(i, data)
        }
    })?;
    let zeros = zeros.into_inner().unwrap();
    disk.delete_chunks(&zeros)?;
    disk.write_meta()?;
    println!(
        "pushed {} MiB as {} TXT records ({} empty chunks left absent) with {} UPDATE messages in {:.1}s",
        image.len() >> 20,
        disk.chunks() as usize - zeros.len(),
        zeros.len(),
        disk.updates.load(Ordering::Relaxed) + 1,
        started.elapsed().as_secs_f32()
    );
    Ok(())
}

fn pull(args: &Args) -> Res<()> {
    let path = args.rest.first().ok_or(USAGE)?;
    let disk = Disk::open(args.client()?, args.or("disk", "root"))?;
    let out = std::fs::File::create(path)?;
    out.set_len(disk.size)?;
    let out = Mutex::new(out);
    parallel(disk.chunks(), 16, |i| {
        let data = disk.fetch(i)?;
        if data.iter().any(|b| *b != 0) {
            let mut f = out.lock().unwrap();
            f.seek(SeekFrom::Start(i * disk.chunk as u64))?;
            f.write_all(&data)?;
        }
        Ok(())
    })?;
    println!("pulled {} MiB with {} TXT queries", disk.size >> 20, disk.queries.load(Ordering::Relaxed));
    Ok(())
}

const PARTS_MAGIC: &str = "dnsdrive-parts=";

/// Store a file in one TXT record, or with --parts N split it into records
/// of N bytes at p0.NAME, p1.NAME, ... with the part count at NAME itself.
fn put(args: &Args) -> Res<()> {
    let data = std::fs::read(args.rest.first().ok_or(USAGE)?)?;
    let name = args.get("name")?.to_string();
    let client = args.client()?;
    if let Some(size) = args.opts.get("parts") {
        let parts: Vec<&[u8]> = data.chunks(size.parse()?).collect();
        parallel(parts.len() as u64, 8, |i| {
            client.update(&[wire::Op::Put { name: format!("p{i}.{name}"), data: parts[i as usize], ttl: 300 }])
        })?;
        let index = format!("{PARTS_MAGIC}{}", parts.len());
        client.update(&[wire::Op::Put { name: name.clone(), data: index.as_bytes(), ttl: 300 }])?;
        println!("stored {} bytes as {} TXT records p0..p{} under {name}", data.len(), parts.len(), parts.len() - 1);
        return Ok(());
    }
    let rdata = wire::txt_encode(&data).len();
    if rdata > u16::MAX as usize {
        return Err(format!("{} bytes need {rdata} bytes of rdata; one record holds at most 65535", data.len()).into());
    }
    client.update(&[wire::Op::Put { name: name.clone(), data: &data, ttl: 60 }])?;
    println!("stored {} bytes in one TXT record at {name} ({rdata} of 65535 bytes of rdata used)", data.len());
    Ok(())
}

/// Fetch the payload at a name: either the TXT record itself, or, when that
/// record is an index ("dnsdrive-parts=N"), the parts p0..pN-1 joined.
fn get(args: &Args) -> Res<()> {
    let name = args.get("name")?;
    let client = Client::new(Transport::parse(args.get("server")?)?, ".", None);
    let mut data = client.query_txt(name)?.ok_or(format!("no TXT record at {name}"))?;
    let count = std::str::from_utf8(&data).ok().and_then(|s| s.strip_prefix(PARTS_MAGIC)).map(|n| n.trim().parse::<u64>());
    if let Some(count) = count {
        let count = count?;
        let parts = Mutex::new(vec![Vec::new(); count as usize]);
        parallel(count, 8, |i| {
            let part = client.query_txt(&format!("p{i}.{name}"))?.ok_or(format!("missing part p{i}.{name}"))?;
            parts.lock().unwrap()[i as usize] = part;
            Ok(())
        })?;
        data = parts.into_inner().unwrap().concat();
        eprintln!("dnsdrive: fetched {} bytes from {count} TXT records under {name}", data.len());
    } else {
        eprintln!("dnsdrive: fetched {} bytes from the TXT record at {name}", data.len());
    }
    std::fs::write(args.rest.first().ok_or(USAGE)?, &data)?;
    Ok(())
}

/// Plain DNS on UDP and TCP in front of a DoH server, so stock tools such as
/// dig and nsupdate can talk to it. Messages are forwarded byte for byte.
fn proxy(args: &Args) -> Res<()> {
    let upstream = Arc::new(Transport::parse(args.get("server")?)?);
    let listen = args.or("listen", "127.0.0.1:5353").to_string();
    let udp = Arc::new(UdpSocket::bind(&listen)?);
    let tcp = TcpListener::bind(&listen)?;
    eprintln!("dnsdrive: forwarding DNS on {listen} (udp+tcp) to {}", args.get("server")?);
    let up = upstream.clone();
    std::thread::spawn(move || {
        for conn in tcp.incoming() {
            let (Ok(mut conn), up) = (conn, up.clone()) else { continue };
            std::thread::spawn(move || loop {
                let mut len = [0u8; 2];
                if conn.read_exact(&mut len).is_err() {
                    return;
                }
                let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                if conn.read_exact(&mut msg).is_err() {
                    return;
                }
                let Ok(resp) = up.exchange(&msg) else { return };
                let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&resp);
                if conn.write_all(&framed).is_err() {
                    return;
                }
            });
        }
    });
    loop {
        let mut buf = vec![0u8; 65535];
        let (n, peer) = udp.recv_from(&mut buf)?;
        buf.truncate(n);
        let (up, udp) = (upstream.clone(), udp.clone());
        std::thread::spawn(move || {
            let Ok(mut resp) = up.exchange(&buf) else { return };
            if resp.len() > 1232 && resp.len() >= 12 {
                // Too big for UDP: send just the header with TC set so the
                // client retries over TCP.
                resp.truncate(12);
                resp[2] |= 0x02;
                resp[4..12].fill(0);
            }
            let _ = udp.send_to(&resp, peer);
        });
    }
}

fn run() -> Res<()> {
    let mut argv = std::env::args().skip(1);
    let cmd = argv.next().unwrap_or_default();
    let mut args = Args { opts: HashMap::new(), rest: Vec::new() };
    while let Some(a) = argv.next() {
        match a.strip_prefix("--") {
            Some(k) => {
                args.opts.insert(k.to_string(), argv.next().ok_or(format!("--{k} needs a value"))?);
            }
            None => args.rest.push(a),
        }
    }
    match cmd.as_str() {
        "push" => push(&args),
        "pull" => pull(&args),
        "proxy" => proxy(&args),
        "serial" => {
            println!("{}", args.client()?.soa_serial()?);
            Ok(())
        }
        "put" => put(&args),
        "get" => get(&args),
        "attach" => {
            let device = args.rest.first().ok_or(USAGE)?;
            let disk = Disk::open(args.client()?, args.or("disk", "root"))?;
            nbd::attach(Arc::new(disk), device)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("dnsdrive: {e}");
        std::process::exit(1);
    }
}
