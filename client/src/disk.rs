//! A disk image stored as TXT records: chunk N lives at
//! `c<N hex>.<disk>.<zone>`. A missing name reads as zeros. Reads are cached
//! in RAM; writes go to the cache and are pushed out by background flushers
//! as RFC 2136 UPDATEs.

use crate::client::Client;
use crate::wire::{Op, Res};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

pub const META_VERSION: &str = "dnsdrive1";

#[derive(Default)]
struct State {
    cache: HashMap<u64, Vec<u8>>,
    dirty: BTreeSet<u64>,
    flushing: HashSet<u64>,
}

pub struct Disk {
    pub client: Client,
    /// `<disk>.<zone>.`
    pub base: String,
    pub size: u64,
    pub chunk: usize,
    pub ttl: u32,
    state: Mutex<State>,
    changed: Condvar,
    pub queries: AtomicU64,
    pub updates: AtomicU64,
}

fn meta_name(base: &str) -> String {
    format!("_meta.{base}")
}

impl Disk {
    pub fn new(client: Client, disk: &str, size: u64, chunk: usize) -> Disk {
        let base = format!("{}.{}.", disk, client.zone.trim_end_matches('.'));
        Disk {
            client,
            base,
            size,
            chunk,
            ttl: 0,
            state: Mutex::default(),
            changed: Condvar::new(),
            queries: AtomicU64::new(0),
            updates: AtomicU64::new(0),
        }
    }

    /// Open an existing disk by reading its `_meta` record.
    pub fn open(client: Client, disk: &str) -> Res<Disk> {
        let mut d = Disk::new(client, disk, 0, 0);
        let name = meta_name(&d.base);
        let meta = d.client.query_txt(&name)?.ok_or(format!("no disk found at {name}"))?;
        let meta = String::from_utf8_lossy(&meta).to_string();
        let field = |k: &str| meta.split(';').find_map(|kv| kv.strip_prefix(k)).map(str::to_string);
        if field("v=").as_deref() != Some(META_VERSION) {
            return Err(format!("unrecognised disk metadata: {meta}").into());
        }
        d.size = field("size=").and_then(|v| v.parse().ok()).ok_or("bad size in metadata")?;
        d.chunk = field("chunk=").and_then(|v| v.parse().ok()).ok_or("bad chunk in metadata")?;
        if d.chunk == 0 || d.size % d.chunk as u64 != 0 {
            return Err("disk size is not a multiple of the chunk size".into());
        }
        Ok(d)
    }

    pub fn write_meta(&self) -> Res<()> {
        let meta = format!("v={META_VERSION};size={};chunk={}", self.size, self.chunk);
        self.client.update(&[Op::Put { name: meta_name(&self.base), data: meta.as_bytes(), ttl: self.ttl }])
    }

    pub fn chunks(&self) -> u64 {
        self.size / self.chunk as u64
    }

    pub fn chunk_name(&self, i: u64) -> String {
        format!("c{:06x}.{}", i, self.base)
    }

    pub fn fetch(&self, i: u64) -> Res<Vec<u8>> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        match self.client.query_txt(&self.chunk_name(i))? {
            None => Ok(vec![0; self.chunk]),
            Some(data) if data.len() == self.chunk => Ok(data),
            Some(data) => Err(format!("chunk {i} has {} bytes, expected {}", data.len(), self.chunk).into()),
        }
    }

    /// Store one chunk on the server. All-zero chunks are stored as absence.
    pub fn store(&self, i: u64, data: &[u8]) -> Res<()> {
        self.updates.fetch_add(1, Ordering::Relaxed);
        let name = self.chunk_name(i);
        if data.iter().all(|b| *b == 0) {
            self.client.update(&[Op::Del { name }])
        } else {
            self.client.update(&[Op::Put { name, data, ttl: self.ttl }])
        }
    }

    /// Delete many chunks in few messages.
    pub fn delete_chunks(&self, indices: &[u64]) -> Res<()> {
        for batch in indices.chunks(300) {
            let ops: Vec<Op> = batch.iter().map(|i| Op::Del { name: self.chunk_name(*i) }).collect();
            self.updates.fetch_add(1, Ordering::Relaxed);
            self.client.update(&ops)?;
        }
        Ok(())
    }

    /// Make sure chunk `i` is in the cache.
    fn load(&self, i: u64) -> Res<()> {
        if self.state.lock().unwrap().cache.contains_key(&i) {
            return Ok(());
        }
        let data = self.fetch(i)?;
        // A write may have landed while we were fetching; it wins.
        self.state.lock().unwrap().cache.entry(i).or_insert(data);
        Ok(())
    }

    /// Chunk index, offset within it, and length, for each piece of a range.
    fn pieces(&self, off: u64, len: usize) -> Vec<(u64, usize, usize)> {
        let c = self.chunk as u64;
        let (mut pos, end, mut out) = (off, off + len as u64, Vec::new());
        while pos < end {
            let i = pos / c;
            let within = (pos % c) as usize;
            let n = (self.chunk - within).min((end - pos) as usize);
            out.push((i, within, n));
            pos += n as u64;
        }
        out
    }

    pub fn read(&self, off: u64, buf: &mut [u8]) -> Res<()> {
        let pieces = self.pieces(off, buf.len());
        let missing: Vec<u64> = {
            let st = self.state.lock().unwrap();
            pieces.iter().map(|p| p.0).filter(|i| !st.cache.contains_key(i)).collect()
        };
        if missing.len() == 1 {
            self.load(missing[0])?;
        } else if !missing.is_empty() {
            std::thread::scope(|s| {
                let handles: Vec<_> = missing.iter().map(|i| s.spawn(move || self.load(*i))).collect();
                handles.into_iter().try_for_each(|h| h.join().unwrap())
            })?;
        }
        let st = self.state.lock().unwrap();
        let mut done = 0;
        for (i, within, n) in pieces {
            buf[done..done + n].copy_from_slice(&st.cache[&i][within..within + n]);
            done += n;
        }
        Ok(())
    }

    pub fn write(&self, off: u64, data: &[u8]) -> Res<()> {
        let mut done = 0;
        for (i, within, n) in self.pieces(off, data.len()) {
            if n != self.chunk {
                self.load(i)?; // partial overwrite needs the old contents
            }
            let mut st = self.state.lock().unwrap();
            let chunk = st.cache.entry(i).or_insert_with(|| vec![0; self.chunk]);
            // Rewriting identical bytes (zeroing free space, say) costs nothing.
            if chunk[within..within + n] != data[done..done + n] {
                chunk[within..within + n].copy_from_slice(&data[done..done + n]);
                st.dirty.insert(i);
            }
            done += n;
        }
        self.changed.notify_all();
        Ok(())
    }

    /// Discard: zero whole chunks inside the range (which deletes their
    /// records). Partial chunks are left alone; discard is only a hint.
    pub fn trim(&self, off: u64, len: usize) {
        let mut st = self.state.lock().unwrap();
        for (i, _, n) in self.pieces(off, len) {
            if n == self.chunk {
                st.cache.insert(i, vec![0; self.chunk]);
                st.dirty.insert(i);
            }
        }
        self.changed.notify_all();
    }

    /// Block until every write has been acknowledged by the server.
    pub fn flush(&self) {
        let mut st = self.state.lock().unwrap();
        while !st.dirty.is_empty() || !st.flushing.is_empty() {
            st = self.changed.wait(st).unwrap();
        }
    }

    /// Background worker: send dirty chunks as UPDATEs, forever.
    pub fn flusher(&self) {
        loop {
            let (i, data) = {
                let mut st = self.state.lock().unwrap();
                loop {
                    // Never send the same chunk twice at once, so that an
                    // older version cannot land after a newer one.
                    let pick = st.dirty.iter().find(|i| !st.flushing.contains(i)).copied();
                    if let Some(i) = pick {
                        st.dirty.remove(&i);
                        st.flushing.insert(i);
                        break (i, st.cache[&i].clone());
                    }
                    st = self.changed.wait(st).unwrap();
                }
            };
            while let Err(e) = self.store(i, &data) {
                eprintln!("dnsdrive: update of chunk {i} failed ({e}), retrying");
                std::thread::sleep(Duration::from_secs(1));
            }
            self.state.lock().unwrap().flushing.remove(&i);
            self.changed.notify_all();
        }
    }
}
