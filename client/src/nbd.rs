//! Expose a Disk as a kernel block device using the NBD driver. We hand the
//! kernel one end of a socketpair and serve the NBD transmission protocol on
//! the other, so no handshake and no separate nbd-client is needed.

use crate::disk::Disk;
use crate::wire::Res;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex};

const NBD_SET_SOCK: u64 = 0xab00;
const NBD_SET_BLKSIZE: u64 = 0xab01;
const NBD_DO_IT: u64 = 0xab03;
const NBD_CLEAR_SOCK: u64 = 0xab04;
const NBD_SET_SIZE_BLOCKS: u64 = 0xab07;
const NBD_SET_FLAGS: u64 = 0xab0a;
const FLAG_HAS_FLAGS: u64 = 1;
const FLAG_SEND_FLUSH: u64 = 1 << 2;
const FLAG_SEND_TRIM: u64 = 1 << 5;
const REQUEST_MAGIC: u32 = 0x2560_9513;
const REPLY_MAGIC: u32 = 0x6744_6698;
const BLOCK: u64 = 4096;
const EIO: u32 = 5;

fn ioctl(fd: i32, req: u64, arg: u64) -> Res<()> {
    if unsafe { libc::ioctl(fd, req as _, arg) } < 0 {
        return Err(format!("nbd ioctl {req:#x}: {}", std::io::Error::last_os_error()).into());
    }
    Ok(())
}

fn reply(sock: &Mutex<UnixStream>, handle: &[u8], error: u32, data: &[u8]) {
    let mut out = Vec::with_capacity(16 + data.len());
    out.extend_from_slice(&REPLY_MAGIC.to_be_bytes());
    out.extend_from_slice(&error.to_be_bytes());
    out.extend_from_slice(handle);
    out.extend_from_slice(data);
    let _ = sock.lock().unwrap().write_all(&out);
}

pub fn attach(disk: Arc<Disk>, device: &str) -> Res<()> {
    let dev = OpenOptions::new().read(true).write(true).open(device)?;
    let fd = dev.as_raw_fd();
    let (kernel_end, ours) = UnixStream::pair()?;
    let _ = ioctl(fd, NBD_CLEAR_SOCK, 0);
    ioctl(fd, NBD_SET_BLKSIZE, BLOCK)?;
    ioctl(fd, NBD_SET_SIZE_BLOCKS, disk.size / BLOCK)?;
    ioctl(fd, NBD_SET_FLAGS, FLAG_HAS_FLAGS | FLAG_SEND_FLUSH | FLAG_SEND_TRIM)?;
    ioctl(fd, NBD_SET_SOCK, kernel_end.as_raw_fd() as u64)?;

    // Init systems send SIGTERM to everything at shutdown; the root
    // filesystem still needs us until it has been remounted read-only.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }

    for _ in 0..8 {
        let d = disk.clone();
        std::thread::spawn(move || d.flusher());
    }

    // Reads can block on DNS, so they run on a pool. Writes and flushes are
    // applied in arrival order on the socket thread.
    let writer = Arc::new(Mutex::new(ours.try_clone()?));
    let (tx, rx) = mpsc::channel::<([u8; 8], u64, usize)>();
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..8 {
        let (rx, d, w) = (rx.clone(), disk.clone(), writer.clone());
        std::thread::spawn(move || loop {
            let Ok((handle, off, len)) = rx.lock().unwrap().recv() else { return };
            let mut buf = vec![0u8; len];
            match d.read(off, &mut buf) {
                Ok(()) => reply(&w, &handle, 0, &buf),
                Err(e) => {
                    eprintln!("dnsdrive: read at {off} failed: {e}");
                    reply(&w, &handle, EIO, &[]);
                }
            }
        });
    }

    let (d, w) = (disk.clone(), writer.clone());
    let mut sock = ours;
    std::thread::spawn(move || loop {
        let mut req = [0u8; 28];
        if sock.read_exact(&mut req).is_err() {
            return;
        }
        if u32::from_be_bytes(req[0..4].try_into().unwrap()) != REQUEST_MAGIC {
            eprintln!("dnsdrive: bad NBD request magic");
            return;
        }
        let cmd = u16::from_be_bytes(req[6..8].try_into().unwrap());
        let handle: [u8; 8] = req[8..16].try_into().unwrap();
        let off = u64::from_be_bytes(req[16..24].try_into().unwrap());
        let len = u32::from_be_bytes(req[24..28].try_into().unwrap()) as usize;
        match cmd {
            0 => tx.send((handle, off, len)).unwrap(),
            1 => {
                let mut data = vec![0u8; len];
                if sock.read_exact(&mut data).is_err() {
                    return;
                }
                match d.write(off, &data) {
                    Ok(()) => reply(&w, &handle, 0, &[]),
                    Err(e) => {
                        eprintln!("dnsdrive: write at {off} failed: {e}");
                        reply(&w, &handle, EIO, &[]);
                    }
                }
            }
            2 => return,
            3 => {
                let before = d.updates.load(Ordering::Relaxed);
                d.flush();
                let sent = d.updates.load(Ordering::Relaxed) - before;
                if sent > 0 {
                    eprintln!("dnsdrive: flushed, {sent} DNS UPDATEs acknowledged");
                }
                reply(&w, &handle, 0, &[]);
            }
            4 => {
                d.trim(off, len);
                reply(&w, &handle, 0, &[]);
            }
            _ => reply(&w, &handle, libc::EINVAL as u32, &[]),
        }
    });

    eprintln!(
        "dnsdrive: {device} is {} MiB backed by {} TXT records under {}",
        disk.size >> 20,
        disk.chunks(),
        disk.base
    );
    // Blocks for as long as the device is connected.
    ioctl(fd, NBD_DO_IT, 0)?;
    let _ = ioctl(fd, NBD_CLEAR_SOCK, 0);
    Ok(())
}
