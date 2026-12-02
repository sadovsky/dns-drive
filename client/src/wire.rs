//! Minimal DNS wire format: just enough for TXT queries, RFC 2136 UPDATE
//! messages and RFC 8945 TSIG (hmac-sha256) signing and verification.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const T_SOA: u16 = 6;
pub const T_TXT: u16 = 16;
pub const T_TSIG: u16 = 250;
pub const C_IN: u16 = 1;
pub const C_ANY: u16 = 255;
pub const OPCODE_UPDATE: u16 = 5 << 11;
const TSIG_ALG: &str = "hmac-sha256.";
const TSIG_FUDGE: u16 = 300;

pub fn rcode_name(rcode: u16) -> &'static str {
    [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
        "NXRRSET", "NOTAUTH", "NOTZONE",
    ]
    .get(rcode as usize)
    .copied()
    .unwrap_or("UNKNOWN")
}

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u48(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes()[2..]);
}

/// Append a name in uncompressed, lower-cased wire form.
pub fn put_name(out: &mut Vec<u8>, name: &str) -> Res<()> {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            return Err(format!("label too long in {name}").into());
        }
        out.push(label.len() as u8);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    Ok(())
}

/// Read a (possibly compressed) name. Returns it lower-cased with a trailing
/// dot, plus the offset just past it in the original stream.
pub fn get_name(msg: &[u8], mut pos: usize) -> Res<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(pos).ok_or("truncated name")? as usize;
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1).ok_or("truncated name")? as usize;
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3f) << 8) | lo;
            hops += 1;
            if hops > 64 {
                return Err("compression loop".into());
            }
        } else if len == 0 {
            pos += 1;
            break;
        } else {
            let label = msg.get(pos + 1..pos + 1 + len).ok_or("truncated name")?;
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            name.push('.');
            pos += 1 + len;
        }
    }
    if name.is_empty() {
        name.push('.');
    }
    Ok((name, end.unwrap_or(pos)))
}

pub struct Rr {
    /// 1 = answer/prerequisite, 2 = authority/update, 3 = additional.
    pub section: u8,
    /// Offset of this record in the message (needed to strip TSIG).
    pub start: usize,
    pub name: String,
    pub rtype: u16,
    pub rdata: Vec<u8>,
}

pub struct Msg {
    pub id: u16,
    pub flags: u16,
    pub rrs: Vec<Rr>,
}

impl Msg {
    pub fn rcode(&self) -> u16 {
        self.flags & 0xf
    }
}

fn be16(msg: &[u8], pos: usize) -> Res<u16> {
    let b = msg.get(pos..pos + 2).ok_or("truncated message")?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

pub fn parse(msg: &[u8]) -> Res<Msg> {
    if msg.len() < 12 {
        return Err("short message".into());
    }
    let counts = [be16(msg, 4)?, be16(msg, 6)?, be16(msg, 8)?, be16(msg, 10)?];
    let mut pos = 12;
    for _ in 0..counts[0] {
        pos = get_name(msg, pos)?.1 + 4;
    }
    let mut rrs = Vec::new();
    for section in 1..4u8 {
        for _ in 0..counts[section as usize] {
            let start = pos;
            let (name, p) = get_name(msg, pos)?;
            let rtype = be16(msg, p)?;
            let rdlen = be16(msg, p + 8)? as usize;
            let rdata = msg.get(p + 10..p + 10 + rdlen).ok_or("truncated rdata")?.to_vec();
            pos = p + 10 + rdlen;
            rrs.push(Rr { section, start, name, rtype, rdata });
        }
    }
    Ok(Msg { id: be16(msg, 0)?, flags: be16(msg, 2)?, rrs })
}

/// TXT rdata is a sequence of <=255 byte strings; the bytes are arbitrary.
pub fn txt_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 255 + 1);
    for part in data.chunks(255) {
        out.push(part.len() as u8);
        out.extend_from_slice(part);
    }
    out
}

pub fn txt_decode(rdata: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::with_capacity(rdata.len());
    let mut pos = 0;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        out.extend_from_slice(rdata.get(pos + 1..pos + 1 + len).ok_or("bad TXT rdata")?);
        pos += 1 + len;
    }
    Ok(out)
}

pub fn build_query(id: u16, name: &str, rtype: u16) -> Res<Vec<u8>> {
    let mut m = Vec::with_capacity(64);
    put_u16(&mut m, id);
    put_u16(&mut m, 0x0100); // standard query; RD set so recursive resolvers work too
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    put_name(&mut m, name)?;
    put_u16(&mut m, rtype);
    put_u16(&mut m, C_IN);
    Ok(m)
}

pub enum Op<'a> {
    /// Replace the TXT RRset at `name` with one record holding `data`.
    Put { name: String, data: &'a [u8], ttl: u32 },
    /// Delete the TXT RRset at `name`.
    Del { name: String },
}

/// RFC 2136 UPDATE message: zone section, no prerequisites, update section.
pub fn build_update(id: u16, zone: &str, ops: &[Op]) -> Res<Vec<u8>> {
    let mut m = Vec::new();
    put_u16(&mut m, id);
    put_u16(&mut m, OPCODE_UPDATE);
    put_u16(&mut m, 1); // ZOCOUNT
    put_u16(&mut m, 0); // PRCOUNT
    put_u16(&mut m, 0); // UPCOUNT, patched below
    put_u16(&mut m, 0); // ADCOUNT
    put_name(&mut m, zone)?;
    put_u16(&mut m, T_SOA);
    put_u16(&mut m, C_IN);
    let mut count = 0u16;
    for op in ops {
        let name = match op {
            Op::Put { name, .. } | Op::Del { name } => name,
        };
        // "Delete an RRset": class ANY, TTL 0, empty rdata (RFC 2136 2.5.2).
        put_name(&mut m, name)?;
        put_u16(&mut m, T_TXT);
        put_u16(&mut m, C_ANY);
        put_u32(&mut m, 0);
        put_u16(&mut m, 0);
        count += 1;
        if let Op::Put { name, data, ttl } = op {
            // "Add to an RRset": class of the zone (RFC 2136 2.5.1).
            let rdata = txt_encode(data);
            if rdata.len() > u16::MAX as usize {
                return Err("chunk too large for one record".into());
            }
            put_name(&mut m, name)?;
            put_u16(&mut m, T_TXT);
            put_u16(&mut m, C_IN);
            put_u32(&mut m, *ttl);
            put_u16(&mut m, rdata.len() as u16);
            m.extend_from_slice(&rdata);
            count += 1;
        }
    }
    m[8..10].copy_from_slice(&count.to_be_bytes());
    // Leave room for the TSIG record that gets appended.
    if m.len() > 65535 - 160 {
        return Err("update message too large".into());
    }
    Ok(m)
}

#[derive(Clone)]
pub struct Key {
    pub name: String,
    pub secret: Vec<u8>,
}

fn tsig_vars(key: &Key, time: u64, fudge: u16, error: u16, other: &[u8]) -> Res<Vec<u8>> {
    let mut v = Vec::new();
    put_name(&mut v, &key.name)?;
    put_u16(&mut v, C_ANY);
    put_u32(&mut v, 0);
    put_name(&mut v, TSIG_ALG)?;
    put_u48(&mut v, time);
    put_u16(&mut v, fudge);
    put_u16(&mut v, error);
    put_u16(&mut v, other.len() as u16);
    v.extend_from_slice(other);
    Ok(v)
}

/// Sign `msg` in place by appending a TSIG record. Returns the MAC, which is
/// needed to verify the response.
pub fn tsig_sign(msg: &mut Vec<u8>, key: &Key, now: u64) -> Res<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.secret)?;
    mac.update(msg);
    mac.update(&tsig_vars(key, now, TSIG_FUDGE, 0, &[])?);
    let mac = mac.finalize().into_bytes().to_vec();

    let mut rdata = Vec::new();
    put_name(&mut rdata, TSIG_ALG)?;
    put_u48(&mut rdata, now);
    put_u16(&mut rdata, TSIG_FUDGE);
    put_u16(&mut rdata, mac.len() as u16);
    rdata.extend_from_slice(&mac);
    rdata.extend_from_slice(&[msg[0], msg[1]]); // original id
    put_u16(&mut rdata, 0); // error
    put_u16(&mut rdata, 0); // other len

    put_name(msg, &key.name)?;
    put_u16(msg, T_TSIG);
    put_u16(msg, C_ANY);
    put_u32(msg, 0);
    put_u16(msg, rdata.len() as u16);
    msg.extend_from_slice(&rdata);
    let ar = be16(msg, 10)? + 1;
    msg[10..12].copy_from_slice(&ar.to_be_bytes());
    Ok(mac)
}

/// Check the TSIG on a response to a request we signed with `req_mac`.
pub fn tsig_verify(resp: &[u8], parsed: &Msg, key: &Key, req_mac: &[u8], now: u64) -> Res<()> {
    let tsig = parsed
        .rrs
        .last()
        .filter(|rr| rr.rtype == T_TSIG && rr.section == 3)
        .ok_or("response is not TSIG signed")?;
    if tsig.name.trim_end_matches('.') != key.name.to_ascii_lowercase().trim_end_matches('.') {
        return Err("response signed with a different key".into());
    }
    let rd = &tsig.rdata;
    let (alg, p) = get_name(rd, 0)?;
    if alg != TSIG_ALG {
        return Err(format!("unsupported TSIG algorithm {alg}").into());
    }
    let fixed = rd.get(p..p + 10).ok_or("short TSIG")?;
    let time = fixed[..6].iter().fold(0u64, |t, b| (t << 8) | *b as u64);
    let fudge = u16::from_be_bytes([fixed[6], fixed[7]]);
    let mac_len = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
    let their_mac = rd.get(p + 10..p + 10 + mac_len).ok_or("short TSIG")?;
    let q = p + 10 + mac_len;
    let orig_id = rd.get(q..q + 2).ok_or("short TSIG")?;
    let error = be16(rd, q + 2)?;
    let other_len = be16(rd, q + 4)? as usize;
    let other = rd.get(q + 6..q + 6 + other_len).ok_or("short TSIG")?;

    let mut mac = Hmac::<Sha256>::new_from_slice(&key.secret)?;
    mac.update(&(req_mac.len() as u16).to_be_bytes());
    mac.update(req_mac);
    // The message as it was before the TSIG record was appended.
    let mut head = resp[..12].to_vec();
    head[..2].copy_from_slice(orig_id);
    let ar = be16(resp, 10)? - 1;
    head[10..12].copy_from_slice(&ar.to_be_bytes());
    mac.update(&head);
    mac.update(&resp[12..tsig.start]);
    mac.update(&tsig_vars(key, time, fudge, error, other)?);
    mac.verify_slice(their_mac).map_err(|_| "bad TSIG signature on response")?;
    if now.abs_diff(time) > fudge as u64 {
        return Err("TSIG time on response is outside the allowed window".into());
    }
    Ok(())
}
