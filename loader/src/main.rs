//! dnsboot: a UEFI program that loads Linux out of DNS.
//!
//! It brings the network up, fetches a kernel and an initramfs from TXT
//! records (DNS wire-format queries carried over HTTP, RFC 8484 style), and
//! starts the kernel through its EFI entry point. Nothing of Linux is stored
//! locally.
//!
//! Configuration comes from the load options (QEMU: -append):
//!   dnsboot.server=http://host/dns-query   DoH endpoint, plain HTTP
//!   dnsboot.addr=1.2.3.4                   optional: its address, to skip the
//!                                          firmware's own name lookup
//!   dnsboot.kernel=NAME  dnsboot.initrd=NAME
//! The whole option string is also passed on as the kernel command line.
#![no_main]
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ffi::c_void;
use uefi::boot::{self, LoadImageSource, SearchType};
use uefi::prelude::*;
use uefi::proto::loaded_image::LoadedImage;
use uefi::boot::ScopedProtocol;
use uefi::proto::network::http::{Http, HttpBinding};
use uefi::proto::network::ip4config2::Ip4Config2;
use uefi::{println, CString16, Guid};
use uefi_raw::protocol::device_path::DevicePathProtocol;
use uefi_raw::protocol::media::LoadFile2Protocol;
use uefi_raw::protocol::network::http::{
    HttpAccessPoint, HttpConfigData, HttpHeader, HttpMessage, HttpMethod, HttpRequestData,
    HttpResponseData, HttpStatusCode, HttpToken, HttpV4AccessPoint, HttpVersion,
};
use uefi_raw::Boolean;

const PARTS_MAGIC: &str = "dnsdrive-parts=";

fn base64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..=chunk.len() {
            out.push(TABLE[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// A standard query for the TXT record set at `name`.
fn txt_query(name: &str) -> Vec<u8> {
    let mut m = alloc::vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 16, 0, 1]);
    m
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
        if len == 0 {
            return Some(pos);
        }
    }
}

/// The payload of the first TXT record in a response: its strings joined.
fn txt_answer(msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() < 12 || msg[3] & 0x0f != 0 || u16::from_be_bytes([msg[6], msg[7]]) == 0 {
        return None;
    }
    let mut pos = skip_name(msg, 12)? + 4;
    loop {
        pos = skip_name(msg, pos)?;
        let head = msg.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([head[0], head[1]]);
        let rdlen = u16::from_be_bytes([head[8], head[9]]) as usize;
        let rdata = msg.get(pos + 10..pos + 10 + rdlen)?;
        pos += 10 + rdlen;
        if rtype != 16 {
            continue;
        }
        let (mut out, mut p) = (Vec::with_capacity(rdlen), 0);
        while p < rdata.len() {
            let n = rdata[p] as usize;
            out.extend_from_slice(rdata.get(p + 1..p + 1 + n)?);
            p += 1 + n;
        }
        return Some(out);
    }
}

/// One HTTP client instance of the firmware's network stack.
struct Conn {
    binding: ScopedProtocol<HttpBinding>,
    child: Handle,
    http: ScopedProtocol<Http>,
}

fn open<P: uefi::proto::ProtocolPointer + ?Sized>(handle: Handle) -> uefi::Result<ScopedProtocol<P>> {
    unsafe {
        boot::open_protocol::<P>(
            boot::OpenProtocolParams { handle, agent: boot::image_handle(), controller: None },
            boot::OpenProtocolAttributes::GetProtocol,
        )
    }
}

impl Conn {
    fn new(nic: Handle) -> uefi::Result<Conn> {
        let mut binding = open::<HttpBinding>(nic)?;
        let child = binding.create_child()?;
        let mut http = open::<Http>(child)?;
        let mut ip4 = HttpV4AccessPoint { use_default_addr: true.into(), ..Default::default() };
        http.configure(&HttpConfigData {
            // HTTP/1.0: one request per connection. With 1.1 the firmware
            // never completes the read of a response body.
            http_version: HttpVersion::HTTP_VERSION_10,
            time_out_millisec: 15_000,
            local_addr_is_ipv6: false.into(),
            access_point: HttpAccessPoint { ipv4_node: &mut ip4 },
        })?;
        Ok(Conn { binding, child, http })
    }

    /// Run one request or response token to completion.
    fn wait(&mut self, token: &mut HttpToken) -> uefi::Result<()> {
        // The firmware writes token.status from inside poll(), through a
        // pointer the compiler cannot see. Read it volatile, or an optimised
        // build may load it once and spin forever.
        let status = || unsafe { core::ptr::read_volatile(&raw const token.status) };
        while status() == Status::NOT_READY {
            self.http.poll()?;
        }
        match status() {
            Status::SUCCESS => Ok(()),
            status => Err(status.into()),
        }
    }

    /// GET `url`, sending `host` as the Host header, and return the body.
    fn get(&mut self, url: &str, host: &str) -> uefi::Result<Vec<u8>> {
        let url16 = CString16::try_from(url).map_err(|_| Status::INVALID_PARAMETER)?;
        let host = format!("{host}\0");
        let mut request = HttpRequestData { method: HttpMethod::GET, url: url16.as_ptr().cast() };
        let mut headers = [
            HttpHeader { field_name: c"Host".as_ptr().cast(), field_value: host.as_ptr() },
            HttpHeader { field_name: c"Accept".as_ptr().cast(), field_value: c"application/dns-message".as_ptr().cast() },
        ];
        let mut message = HttpMessage::default();
        message.data.request = &mut request;
        message.header_count = headers.len();
        message.header = headers.as_mut_ptr();
        let mut token = HttpToken { status: Status::NOT_READY, message: &mut message, ..Default::default() };
        self.http.request(&mut token)?;
        self.wait(&mut token)?;

        // First response token carries the status line and headers; later
        // ones carry only more body.
        let mut body = Vec::new();
        let mut buffer = alloc::vec![0u8; 16 * 1024];
        let mut expected = None;
        loop {
            let mut response = HttpResponseData { status_code: HttpStatusCode::STATUS_UNSUPPORTED };
            let mut message = HttpMessage::default();
            if expected.is_none() {
                message.data.response = &mut response;
            }
            // Never ask for more than is left, or the read waits for bytes
            // that will not come.
            message.body_length = match expected {
                Some(length) => buffer.len().min(length - body.len()),
                None => buffer.len(),
            };
            message.body = buffer.as_mut_ptr().cast();
            let mut token = HttpToken { status: Status::NOT_READY, message: &mut message, ..Default::default() };
            self.http.response(&mut token)?;
            self.wait(&mut token)?;
            if expected.is_none() {
                if response.status_code != HttpStatusCode::STATUS_200_OK {
                    return Err(Status::HTTP_ERROR.into());
                }
                let mut length = 0;
                for i in 0..message.header_count {
                    // SAFETY: the firmware wrote header_count entries of
                    // NUL-terminated strings, which we must free.
                    unsafe {
                        let header = &*message.header.add(i);
                        let name = core::ffi::CStr::from_ptr(header.field_name.cast()).to_bytes();
                        let value = core::ffi::CStr::from_ptr(header.field_value.cast()).to_bytes();
                        if name.eq_ignore_ascii_case(b"content-length") {
                            length = core::str::from_utf8(value).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                        }
                        for field in [header.field_name, header.field_value] {
                            if let Some(field) = core::ptr::NonNull::new(field.cast_mut()) {
                                let _ = boot::free_pool(field.cast());
                            }
                        }
                    }
                }
                if let Some(array) = core::ptr::NonNull::new(message.header) {
                    let _ = unsafe { boot::free_pool(array.cast()) };
                }
                expected = Some(length);
            }
            body.extend_from_slice(&buffer[..message.body_length]);
            if body.len() >= expected.unwrap_or(0) || message.body_length == 0 {
                return Ok(body);
            }
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.binding.destroy_child(self.child);
    }
}

struct Dns {
    conn: Conn,
    nic: Handle,
    /// URL with the host replaced by its address, if one was given.
    url: String,
    host: String,
    queries: usize,
}

impl Dns {
    fn connect(nic: Handle, server: &str, addr: Option<&str>) -> Result<Dns, String> {
        let host = server.split('/').nth(2).ok_or("dnsboot.server must be an http:// URL")?.to_string();
        if !server.starts_with("http://") {
            return Err("dnsboot.server must be a plain http:// URL (the firmware trusts no certificates)".into());
        }
        let url = match addr {
            Some(addr) => server.replacen(host.as_str(), addr, 1),
            None => server.to_string(),
        };
        let conn = Conn::new(nic).map_err(|e| format!("HTTP setup failed: {e:?}"))?;
        Ok(Dns { conn, nic, url, host, queries: 0 })
    }

    /// One TXT lookup, retried on a fresh connection if the transport fails.
    fn txt(&mut self, name: &str) -> Option<Vec<u8>> {
        let url = format!("{}?dns={}", self.url, base64url(&txt_query(name)));
        self.queries += 1;
        for attempt in 0..4 {
            match self.conn.get(&url, &self.host) {
                Ok(body) => return txt_answer(&body),
                Err(e) => {
                    // A server that closes after each response makes the
                    // next request fail once; that first retry is routine.
                    if attempt > 0 {
                        println!("dnsboot: query for {name} failed ({:?}), retry {}", e.status(), attempt + 1);
                    }
                    if let Ok(fresh) = Conn::new(self.nic) {
                        self.conn = fresh;
                    }
                }
            }
        }
        None
    }

    /// A payload stored at `name`: one record, or an index record
    /// ("dnsdrive-parts=N") pointing at p0.NAME .. p(N-1).NAME.
    fn fetch(&mut self, name: &str) -> Option<Vec<u8>> {
        let index = self.txt(name)?;
        let count = core::str::from_utf8(&index).ok().and_then(|s| s.strip_prefix(PARTS_MAGIC));
        let Some(count) = count.and_then(|n| n.trim().parse::<usize>().ok()) else {
            return Some(index);
        };
        let mut data = Vec::new();
        for i in 0..count {
            data.extend_from_slice(&self.txt(&format!("p{i}.{name}"))?);
            if i % 16 == 15 || i + 1 == count {
                println!("dnsboot:   {name}: {}/{count} records, {} KiB", i + 1, data.len() / 1024);
            }
        }
        Some(data)
    }
}

// --- initrd hand-over -------------------------------------------------------
// Linux's EFI stub asks for its initrd through the LoadFile2 protocol on a
// handle carrying this vendor-media device path (LINUX_EFI_INITRD_MEDIA_GUID).

static mut INITRD: &[u8] = &[];

#[repr(C, packed)]
struct InitrdPath {
    vendor: [u8; 4],
    guid: Guid,
    end: [u8; 4],
}

static INITRD_PATH: InitrdPath = InitrdPath {
    vendor: [0x04, 0x03, 20, 0], // media device path, vendor node, 20 bytes
    guid: uefi::guid!("5568e427-68fc-4f3d-ac74-ca555231cc68"),
    end: [0x7f, 0xff, 4, 0],
};

unsafe extern "efiapi" fn initrd_load_file(
    _this: *mut LoadFile2Protocol,
    _path: *const DevicePathProtocol,
    _boot_policy: Boolean,
    size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    let initrd = unsafe { INITRD };
    if size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    unsafe {
        if buffer.is_null() || *size < initrd.len() {
            *size = initrd.len();
            return Status::BUFFER_TOO_SMALL;
        }
        core::ptr::copy_nonoverlapping(initrd.as_ptr(), buffer.cast::<u8>(), initrd.len());
        *size = initrd.len();
    }
    Status::SUCCESS
}

static mut INITRD_LOADER: LoadFile2Protocol = LoadFile2Protocol { load_file: initrd_load_file };

fn offer_initrd(initrd: Vec<u8>) -> uefi::Result<()> {
    unsafe {
        INITRD = initrd.leak();
        let handle = boot::install_protocol_interface(
            None,
            &DevicePathProtocol::GUID,
            (&raw const INITRD_PATH).cast(),
        )?;
        boot::install_protocol_interface(Some(handle), &LoadFile2Protocol::GUID, (&raw const INITRD_LOADER).cast())?;
    }
    Ok(())
}

fn option<'a>(options: &'a str, key: &str) -> Option<&'a str> {
    options.split_whitespace().find_map(|word| word.strip_prefix(key))
}

fn run() -> Result<(), String> {
    let options = {
        let image = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
            .map_err(|e| format!("no loaded image: {e:?}"))?;
        image.load_options_as_cstr16().map(|s| s.to_string()).unwrap_or_default()
    };
    let server = option(&options, "dnsboot.server=").ok_or("dnsboot.server= is not set")?;
    let kernel_name = option(&options, "dnsboot.kernel=").ok_or("dnsboot.kernel= is not set")?;
    let initrd_name = option(&options, "dnsboot.initrd=").ok_or("dnsboot.initrd= is not set")?;

    // The firmware only starts the drivers it needs to boot; make it bind
    // the network stack to the card.
    if let Ok(handles) = boot::locate_handle_buffer(SearchType::AllHandles) {
        for handle in handles.iter() {
            let _ = boot::connect_controller(*handle, &[], None, true);
        }
    }
    let nic = *boot::find_handles::<HttpBinding>()
        .map_err(|e| format!("no network card with an HTTP stack: {e:?}"))?
        .first()
        .ok_or("no network card with an HTTP stack")?;
    Ip4Config2::new(nic)
        .and_then(|mut ip| ip.ifup())
        .map_err(|e| format!("DHCP failed: {e:?}"))?;

    println!("dnsboot: loading Linux from DNS TXT records via {server}");
    let mut dns = Dns::connect(nic, server, option(&options, "dnsboot.addr="))?;
    let kernel = dns.fetch(kernel_name).ok_or(format!("cannot fetch kernel {kernel_name}"))?;
    let initrd = dns.fetch(initrd_name).ok_or(format!("cannot fetch initrd {initrd_name}"))?;
    println!(
        "dnsboot: kernel {} KiB + initramfs {} KiB from {} DNS queries; starting Linux",
        kernel.len() / 1024,
        initrd.len() / 1024,
        dns.queries
    );
    drop(dns);

    offer_initrd(initrd).map_err(|e| format!("cannot offer initrd: {e:?}"))?;
    let image = boot::load_image(
        boot::image_handle(),
        LoadImageSource::FromBuffer { buffer: &kernel, file_path: None },
    )
    .map_err(|e| format!("firmware rejected the kernel image: {e:?}"))?;
    let cmdline = CString16::try_from(options.as_str()).map_err(|_| "bad characters in options")?;
    {
        let mut loaded = boot::open_protocol_exclusive::<LoadedImage>(image)
            .map_err(|e| format!("no loaded image for the kernel: {e:?}"))?;
        unsafe {
            loaded.set_load_options(cmdline.as_ptr().cast(), (cmdline.num_bytes()) as u32);
        }
    }
    boot::start_image(image).map_err(|e| format!("kernel returned: {e:?}"))?;
    Ok(())
}

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();
    if option_env!("DNSBOOT_DEBUG").is_some() {
        log::set_max_level(log::LevelFilter::Debug);
    } else {
        log::set_max_level(log::LevelFilter::Warn);
    }
    if let Err(e) = run() {
        println!("dnsboot: {e}");
        boot::stall(core::time::Duration::from_secs(5));
        return Status::LOAD_ERROR;
    }
    Status::SUCCESS
}
