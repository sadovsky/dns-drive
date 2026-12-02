# dns-drive

*This is what Big Hard Drive doesn't want you to know about Linux!*

Linux that boots from DNS.

A VM with no disk gets its system out of DNS TXT records. In the basic setup
a kernel and a 2.5 MB initramfs boot locally and fetch the rest; with the
UEFI loader in `loader/`, the kernel and initramfs come from DNS as well and
the only local code is a 52 KB boot program. In the most complete version the root
filesystem is a read/write disk whose blocks are TXT records, read with
ordinary queries and written with RFC 2136 UPDATE messages signed with TSIG.

It started as an excuse to implement RFC 2136 end to end: a client, and a
server that runs on Cloudflare Workers.

![demo](docs/demo.gif)

([docs/demo.mp4](docs/demo.mp4) is the same recording as video. There is a
write-up at [manvsmidi.com/projects/dns-drive](https://manvsmidi.com/projects/dns-drive/).)

## In a browser

`web/` is the same idea with nothing to install. A page of JavaScript acts as
the boot loader: it fetches a 32-bit kernel and the BusyBox image out of TXT
records using only DNS-over-HTTPS queries (about 250 of them, 8 MB), then
runs them in [v86](https://github.com/copy/v86), an x86 emulator compiled to
WebAssembly. In the browser's network panel every request is a DNS lookup.

![Linux booted from DNS in a browser tab](docs/browser.png)

- The kernel comes from the Worker, which allows cross-origin reads (GET
  only). The userland can come from any hosted zone through a public DoH
  resolver such as `cloudflare-dns.com`.
- v86 emulates 32-bit x86 only, so the BusyBox image is built 32-bit. The
  same image also runs under the 64-bit kernel in QEMU.
- The page also shows the read/write zone's SOA serial live. The server
  raises it by one for every update, so it ticks whenever a VM anywhere
  writes to its DNS-backed disk. `dnsdrive serial --server S --zone Z`
  prints the same number.
- The VM in the browser has no network, and the page is read-only: a
  signing key in a web page would be a key for everyone.

```sh
cp web/config.example.js web/config.js      # point it at your Worker and zone
$DNSDRIVE put --server $W --zone $ZONE --name kernel32.$ZONE --parts 60000 \
    tools/alpine32/kernel/boot/vmlinuz-virt
(cd web && python3 -m http.server 8090)     # then open http://127.0.0.1:8090/
```

## Four ways to put Linux in DNS

| | Where the system lives | Size | Writable | DNS server needed |
|---|---|---|---|---|
| **Disk** | ext4 image, one TXT record per 16 KiB chunk | 64 MiB disk, about 560 records | yes, via RFC 2136 | one you control (BIND, or the Worker here) |
| **Record** | one TXT record with raw binary data | 57 KB of a 65,535-byte maximum | no | one that allows full-size records |
| **Shell** | one plain-text TXT record | 2,280 characters | no | any hosted DNS, read through any resolver |
| **Parts** | plain-text TXT records `p0.NAME`, `p1.NAME`, ... | 117 records of 2,200 characters | no | any hosted DNS, read through any resolver |

- **Disk** runs Alpine with a persistent root: `apk add` works, files survive
  a reboot, and `sync` returns only when the DNS server has acknowledged every
  UPDATE.
- **Record** shows the protocol ceiling. A DNS record holds at most 65,535
  bytes, and busybox's shell alone compresses to 63 KB, so the userland is
  sash, a standalone shell with file
  tools built in.
- **Shell** fits the limits of ordinary hosted DNS, where a record is a couple
  of kilobytes of text. Its userland is `tiny/sh.c`: one 2.6 KB static binary
  with no C library that is both init and a shell (`ls`, `cat`, `echo`, `cd`,
  `ps`, `> file`).
- **Parts** removes the size limit by splitting the image across names. This
  one is busybox with `sh`, `vi`, `grep`, `sed`, `top`, `wget` and friends.

The read-only versions unpack into RAM. Only **Disk** uses RFC 2136 at run
time; the others use it (or the DNS host's API) just to publish.

## How it boots

```
QEMU ── kernel + initramfs (local, the only local storage)
          │  busybox, a few kernel modules, the dnsdrive client
          │  DHCP, then read dnsdrive.* from the kernel command line
          │
          ├─ Disk:   dnsdrive attach /dev/nbd0 ── TXT queries / UPDATEs ──► DNS server
          │          mount ext4, switch_root into Alpine
          │
          └─ Record, Shell, Parts:
                     dnsdrive get NAME ── TXT queries ──► DNS server or public resolver
                     unpack the cpio archive into tmpfs, switch_root
```

### The kernel from DNS too

`loader/` is `dnsboot.efi`, a 52 KB UEFI program with no Linux in it. The
firmware starts it; it brings up the network with the firmware's own TCP/IP
stack, fetches the kernel and the initramfs from TXT records (the same
`p0.NAME`, `p1.NAME` scheme, 60 KB of raw binary per record), and starts the
kernel through its EFI entry point, handing it the initramfs over the
`LoadFile2` protocol. From there the boot continues exactly as above, so any
of the four versions can follow.

```
UEFI firmware ── dnsboot.efi (local, 52 KB)
                   │  DHCP, then about 240 TXT queries ──► DNS server
                   └─ start the kernel with the initramfs ── continues as above
```

- Queries are DNS wire format in HTTP GETs (the RFC 8484 `?dns=` form) over
  plain HTTP, because stock firmware trusts no TLS certificates. That means
  the kernel is fetched without any integrity protection.
- The stock Alpine kernel and the initramfs are 14 MB together: 240 records
  on a server that allows full-size records. On hosted DNS they would need
  about 8,700 records, so this part needs the Worker or BIND behind an HTTP
  front end.
- Under QEMU's user networking the firmware's hostname lookup times out, so
  `scripts/run-uefi.sh` resolves the server on the host and passes the
  address to the loader, which still sends the right `Host` header.

`dnsdrive` is one static Rust binary (about 2 MB) containing the DNS wire
format, UPDATE and TSIG, a block device, and a DoH proxy. It speaks classic
DNS over TCP (`tcp://host:port`) or DNS over HTTPS (`https://.../dns-query`).

### The read/write disk

- Chunk N of the disk is the TXT record `c<N hex>.<disk>.<zone>`; TXT strings
  carry raw bytes. `_meta.<disk>.<zone>` holds the disk and chunk size.
- A chunk of zeros is stored as no record at all, and NXDOMAIN reads as
  zeros, so empty space costs nothing.
- `dnsdrive attach` hands the kernel one end of a socketpair through the NBD
  ioctls and serves block requests on the other end. There is no separate NBD
  server or client.
- Chunks are cached in RAM after the first read. Writes go to the cache and
  background threads send them as UPDATEs: "delete RRset" then "add RR" in
  one message, so each write is atomic on the server.
- A flush from the kernel (`sync`, `fsync`, unmount) waits until the server
  has acknowledged every pending UPDATE. Each response must carry a valid
  TSIG or the write is retried.

### The server on Cloudflare Workers

`worker/` is an authoritative DNS server: DNS over HTTPS (RFC 8484) in front
of a SQLite Durable Object that holds the zone.

- RFC 2136 in full: zone section checks, all five prerequisite forms, the
  update prescan, all four update forms, atomic application, and a SOA serial
  that goes up by one for each update that changes something.
- RFC 8945 TSIG with hmac-sha256: updates must be signed, responses are
  signed, with BADKEY, BADSIG and BADTIME handled as the RFC describes.
- Workers cannot listen on port 53, so the transport is HTTPS. The messages
  are ordinary DNS wire format, and `dnsdrive proxy` exposes the Worker on a
  local UDP/TCP port so stock `dig` and `nsupdate` can talk to it.
- Compared against BIND 9.18 with `nsupdate`, result codes matched for every
  operation tried. Known differences are cosmetic: no NS records in positive
  answers, no rotation of records, names inside record data are lower-cased.
- Not implemented: wildcards, delegations, DNSSEC, zone transfers, NOTIFY.

## Build

Needs Linux with: Rust plus the `x86_64-unknown-linux-musl` and
`x86_64-unknown-uefi` targets, `gcc`, `bwrap`, `fakeroot`, `mke2fs`, `cpio`,
`xz`, QEMU, UEFI firmware and BIND 9 (`apt install qemu-system-x86 ovmf
bind9`; no root is needed otherwise).

```sh
scripts/fetch-tools.sh        # Alpine kernel, busybox, and a gcc build root
(cd client && CC_x86_64_unknown_linux_musl=gcc \
    cargo build --release --target x86_64-unknown-linux-musl)
scripts/build-boot.sh         # initramfs, and the ext4 root image for Disk
scripts/build-single.sh       # Record: build/single.cpio.xz
scripts/build-tiny.sh         # Shell:  build/tiny.txt
scripts/build-multi.sh        # Parts:  build/multi.txt
(cd loader && cargo build --release)    # dnsboot.efi, the UEFI loader
```

## Run locally against BIND

```sh
scripts/bind.sh --fresh       # terminal 1: BIND on 127.0.0.1:5353, zone dnsdrive.test
. scripts/env.sh              # terminal 2: sets $DNSDRIVE, $ZONE and the TSIG key
B=tcp://127.0.0.1:5353
```

| Version | Publish | Boot |
|---|---|---|
| Disk | `$DNSDRIVE push --server $B --zone $ZONE build/root.img` | `scripts/run-qemu.sh` |
| Record | `$DNSDRIVE put --server $B --zone $ZONE --name os.$ZONE build/single.cpio.xz` | `RECORD=os.$ZONE scripts/run-qemu.sh` |
| Shell | `$DNSDRIVE put --server $B --zone $ZONE --name tiny.$ZONE build/tiny.txt` | `RECORD=tiny.$ZONE scripts/run-qemu.sh` |
| Parts | `$DNSDRIVE put --server $B --zone $ZONE --name multi.$ZONE --parts 2200 build/multi.txt` | `RECORD=multi.$ZONE scripts/run-qemu.sh` |

`Ctrl-A X` quits QEMU. In the Disk version try
`echo hi > /root/note; sync`, power off, boot again, and read it back; watch
`dig @127.0.0.1 -p 5353 dnsdrive.test SOA` to see the serial climb.
`$DNSDRIVE pull --server $B --zone $ZONE out.img` reads the disk back out of
DNS. `scripts/vm-run.py` drives the VM non-interactively.

## Run against the Worker

```sh
cd worker && npm install && npx wrangler dev          # http://127.0.0.1:8787/dns-query
```

Use `--server http://127.0.0.1:8787/dns-query` for publishing and
`SERVER=http://10.0.2.2:8787/dns-query` for booting (10.0.2.2 is the host as
seen from the VM). For `dig` and `nsupdate`:

```sh
$DNSDRIVE proxy --server http://127.0.0.1:8787/dns-query --listen 127.0.0.1:5454
nsupdate -y hmac-sha256:$KEY_NAME:$KEY_SECRET         # then: server 127.0.0.1 5454
```

Add `--log true` and the proxy prints one line per DNS message as it
forwards it: each TXT query with its size, each UPDATE with its result. Point
a VM at the proxy (`SERVER=tcp://10.0.2.2:5454`) to watch its disk I/O as DNS
traffic. The demo video is recorded this way (`scripts/record-demo.py`): VM
console on the left, the proxy's log and running totals on the right.

To boot the kernel from DNS as well, store it and the initramfs on the
Worker (again after every `build-boot.sh`), then use `run-uefi.sh` in place
of `run-qemu.sh`. It takes the same `SERVER`, `RECORD` and `KEY_FILE`
settings, plus `BOOT_SERVER` for where the kernel lives:

```sh
W=http://127.0.0.1:8787/dns-query
$DNSDRIVE put --server $W --zone $ZONE --name kernel.$ZONE --parts 60000 build/vmlinuz
$DNSDRIVE put --server $W --zone $ZONE --name initrd.$ZONE --parts 60000 build/initramfs.gz
scripts/run-uefi.sh                                   # BOOT_SERVER defaults to the local Worker
```

To deploy, put a fresh base64 secret in a file as `TSIG_SECRET=...` and run
`npx wrangler deploy --secrets-file FILE`. Then use
`https://<name>.<account>.workers.dev/dns-query` as the server, with
`KEY_FILE` pointing at a file holding the same secret.

## Publish to hosted DNS

The Shell and Parts payloads are base64 text, so they fit any DNS host.
For a zone on Cloudflare:

```sh
scripts/publish-cloudflare.sh example.com linux.example.com build/multi.txt
SERVER=tcp://1.1.1.1:53 RECORD=linux.example.com scripts/run-qemu.sh
scripts/unpublish-cloudflare.sh example.com linux.example.com
```

A payload that fits one record goes to the name itself. A larger one becomes
`p0.NAME`, `p1.NAME`, ... with `dnsdrive-parts=N` at `NAME`.

Things learned about hosted DNS along the way:

- Cloudflare's hosted DNS does not accept RFC 2136 updates; records change
  only through its API. The same is true of Route 53.
- Cloudflare documents a 4 KB limit per record, but its API accepted 2,300
  characters of TXT content and refused 2,600, hence 2,200 per part.
- A new free zone holds 200 records, so Parts tops out around 300 KB of
  compressed image there.
- Responses of a couple of kilobytes need TCP. `dig` needs `+tcp` and a
  resolver that answers on TCP, for example `@1.1.1.1`.

## Limits

- Something local always runs first: the kernel and initramfs, or with the
  UEFI loader just `dnsboot.efi`. No firmware can fetch a boot image from
  TXT records by itself.
- The Disk client talks straight to the authoritative server. It has one
  writer: nothing stops two VMs from attaching the same disk and corrupting
  it.
- The ext4 image has no journal, to save UPDATEs. Losing power mid-write may
  need `e2fsck`.
- The whole disk can end up cached in guest RAM.
- Only UPDATE responses are authenticated. Reads are not, so use DoH or a
  trusted network for the Disk version. The read-only versions trust the
  resolver.
- The TSIG secret is passed on the kernel command line.
- Reads from the Worker need no key, so anyone with the URL can read a disk
  stored there.

## Security considerations

This is a demo, and it deliberately uses DNS for something DNS was not
designed to do. The risks fall into two groups.

**Weaknesses of this system itself**

- **No integrity on what boots.** The read-only versions run whatever the
  resolver returns, as root, and the UEFI loader runs whatever kernel it is
  given over plain HTTP. Nothing is signed or hashed, and the zones are
  not DNSSEC-validated by the client. Anyone who can alter the answers (the
  DNS host, the resolver, or the network when plain TCP is used) controls
  the machine. A real design would pin a hash of the image in the initramfs,
  or use dm-verity with the root hash baked in.
- **Reads are unauthenticated.** TSIG protects writes only. Disk contents are
  readable by anyone who can reach the server and guess or enumerate names,
  so nothing private belongs on such a disk. Reads over plain TCP can also
  be observed and modified in transit.
- **One shared secret.** The TSIG key grants write access to the whole zone.
  Here it sits on the kernel command line, visible to every process in the
  guest and in boot logs. There is no per-disk or per-client scoping, and no
  key rotation.
- **No replay or rollback protection beyond TSIG's time window.** A signed
  UPDATE can be replayed within the fudge interval, and nothing stops a
  server from serving an old version of the disk.
- **No coordination between writers.** Two clients attached to one disk will
  corrupt it. An attacker with the key can do the same on purpose.
- **Availability and cost.** The public Worker endpoint answers anyone. It
  can be queried heavily, and a leaked key lets someone fill its storage.
  Large TXT records on a server that answers over UDP can also be abused to
  amplify traffic towards third parties; the Worker avoids that by speaking
  HTTPS only.

**Why networks treat DNS as a channel to watch**

DNS is allowed out of almost every network and is often inspected less than
web traffic. A system that moves arbitrary data in and out through DNS
records therefore looks, to a defender, the same as tooling that hides data
transfer or code delivery inside DNS. The techniques here are long
documented; the point of listing them is so they can be recognised:

- bulk TXT traffic, very large TXT answers, or high-entropy record contents
  and names under a single domain;
- DNS UPDATE messages leaving a network that has no reason to send them;
- DNS over HTTPS to endpoints other than the organisation's own resolver,
  which hides the queries from DNS logging.

Sensible controls are the usual ones: force clients through a resolver you
log, block or alert on direct DNS and unapproved DoH, restrict who may send
dynamic updates, and alert on the volume and entropy patterns above. If you
run this project on a network you do not administer, expect it to trip
those alerts, and ask first.

It may also breach a DNS host's terms of service to use its zones as
general file storage. The public demo here is a few hundred kilobytes in a
zone its owner controls.

## Layout

| Path | What |
|---|---|
| `client/` | `dnsdrive`: wire format, UPDATE, TSIG, NBD block device, DoH proxy |
| `worker/` | the DNS server for Cloudflare Workers |
| `loader/` | `dnsboot.efi`: UEFI program that loads the kernel and initramfs from DNS |
| `web/` | the browser demo: a DNS-over-HTTPS boot loader in JavaScript, plus v86 |
| `boot/` | the initramfs `init` |
| `rootfs-overlay/` | files added to Alpine for the Disk version |
| `single/` | Record userland: sash plus a small init |
| `tiny/` | Shell userland: one C file |
| `multi/` | Parts userland: busybox option list and root files |
| `scripts/` | build, run, publish and recording scripts |

## License

MIT. See [LICENSE](LICENSE).
