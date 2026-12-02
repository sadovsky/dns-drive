// dnsboot.js: the browser's version of the boot loader. It fetches a Linux
// kernel and a root filesystem out of DNS TXT records, using nothing but
// DNS-over-HTTPS queries, and starts them in the v86 emulator.

import { V86 } from "./vendor/libv86.mjs";

const PARTS_MAGIC = "dnsdrive-parts=";
const config = window.DNSDRIVE_CONFIG;
const stats = { queries: 0, bytes: 0 };

// ---- DNS wire format ---------------------------------------------------------

function base64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** A standard query for records of `type` (16 = TXT, 6 = SOA) at `name`. */
function query(name, type) {
  const out = [0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]; // id 0, as RFC 8484 suggests
  for (const label of name.split(".").filter(Boolean)) {
    out.push(label.length, ...new TextEncoder().encode(label));
  }
  out.push(0, 0, type, 0, 1);
  return new Uint8Array(out);
}
const txtQuery = (name) => query(name, 16);

function skipName(msg, pos) {
  for (;;) {
    const len = msg[pos];
    if ((len & 0xc0) === 0xc0) return pos + 2;
    pos += 1 + len;
    if (len === 0) return pos;
  }
}

/** The payload of the first TXT record in a response: its strings joined. */
function txtAnswer(msg) {
  const answers = (msg[6] << 8) | msg[7];
  if (msg.length < 12 || (msg[3] & 0x0f) !== 0 || answers === 0) return null;
  let pos = skipName(msg, 12) + 4;
  for (let i = 0; i < answers; i++) {
    pos = skipName(msg, pos);
    const type = (msg[pos] << 8) | msg[pos + 1];
    const rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
    const rdata = msg.subarray(pos + 10, pos + 10 + rdlen);
    pos += 10 + rdlen;
    if (type !== 16) continue;
    const out = new Uint8Array(rdlen);
    let n = 0;
    for (let p = 0; p < rdata.length; p += 1 + rdata[p]) {
      out.set(rdata.subarray(p + 1, p + 1 + rdata[p]), n);
      n += rdata[p];
    }
    return out.subarray(0, n);
  }
  return null;
}

async function txt(server, name) {
  const url = `${server}?dns=${base64url(txtQuery(name))}`;
  for (let attempt = 0; ; attempt++) {
    try {
      stats.queries++;
      const response = await fetch(url, { headers: { accept: "application/dns-message" } });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const message = new Uint8Array(await response.arrayBuffer());
      const answer = txtAnswer(message);
      if (!answer) throw new Error(`no TXT record at ${name}`);
      stats.bytes += answer.length;
      logMessage("TXT", name, message.length);
      return answer;
    } catch (error) {
      if (attempt >= 3) throw error;
      await new Promise((resolve) => setTimeout(resolve, 300 << attempt));
    }
  }
}

/**
 * A payload stored at `name`: one record, or an index record
 * ("dnsdrive-parts=N") pointing at p0.NAME .. p(N-1).NAME.
 */
async function fetchPayload({ server, name }, onProgress) {
  const index = await txt(server, name);
  const text = new TextDecoder().decode(index.subarray(0, 64));
  if (!text.startsWith(PARTS_MAGIC)) return index;
  const count = parseInt(text.slice(PARTS_MAGIC.length), 10);
  const parts = new Array(count);
  let next = 0;
  let done = 0;
  const worker = async () => {
    while (next < count) {
      const i = next++;
      parts[i] = await txt(server, `p${i}.${name}`);
      onProgress(++done, count);
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** The SOA serial of `zone`, bypassing HTTP caches. */
async function soaSerial({ server, zone }) {
  const url = `${server}?dns=${base64url(query(zone, 6))}`;
  const response = await fetch(url, { headers: { accept: "application/dns-message" }, cache: "no-store" });
  const msg = new Uint8Array(await response.arrayBuffer());
  if (!response.ok || ((msg[6] << 8) | msg[7]) === 0) throw new Error("no SOA");
  const pos = skipName(msg, skipName(msg, 12) + 4);
  const rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
  // SOA rdata ends with five 32-bit fields; the serial is the first of them.
  return new DataView(msg.buffer, pos + 10 + rdlen - 20, 4).getUint32(0);
}

/** Hosted DNS only stores text, so images there are base64. */
function decodeImage(bytes) {
  const isXz = bytes[0] === 0xfd && bytes[1] === 0x37;
  const isGzip = bytes[0] === 0x1f && bytes[1] === 0x8b;
  if (isXz || isGzip) return bytes;
  return Uint8Array.from(atob(new TextDecoder().decode(bytes).trim()), (c) => c.charCodeAt(0));
}

// ---- Page --------------------------------------------------------------------

/** Add one DNS response to the side pane: record type, name, message size. */
function logMessage(kind, name, bytes) {
  const log = document.getElementById("log");
  log.querySelector(".idle")?.remove();
  const item = document.createElement("li");
  const size = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KiB` : `${bytes} B`;
  for (const [cls, text] of [["kind", kind], ["name", name], ["size", size]]) {
    const span = document.createElement("span");
    span.className = cls;
    span.textContent = text;
    item.append(span);
  }
  item.title = name;
  const pinned = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
  log.append(item);
  while (log.childElementCount > 400) log.firstElementChild.remove();
  if (pinned) log.scrollTop = log.scrollHeight;
}

const term = new Terminal({
  fontFamily: '"DejaVu Sans Mono", "Cascadia Mono", Menlo, Consolas, monospace',
  fontSize: 14,
  cursorBlink: true,
  theme: { background: "#0d1117", foreground: "#c9d1d9", cursor: "#8b949e" },
});
const fit = new FitAddon.FitAddon();
term.loadAddon(fit);
term.open(document.getElementById("terminal"));
fit.fit();
addEventListener("resize", () => fit.fit());

const button = document.getElementById("boot");
const start = document.getElementById("start");
const state = document.getElementById("state");
const host = (url) => new URL(url).host;
const kib = (n) => `${Math.round(n / 1024).toLocaleString()} KiB`;
const showStats = () => {
  document.getElementById("queries").textContent = stats.queries.toLocaleString();
  document.getElementById("fetched").textContent = kib(stats.bytes);
};

term.write(
  "\x1b[1;36mLinux from DNS, in your browser\x1b[0m\r\n\r\n" +
    `  kernel   ${config.kernel.name}\r\n           via ${host(config.kernel.server)}\r\n` +
    `  userland ${config.root.name}\r\n           via ${host(config.root.server)}\r\n\r\n` +
    "Every byte of the system arrives as DNS TXT records; the pane on the\r\n" +
    "right lists each query as it happens.\r\n",
);

async function download(label, source) {
  const line = (text) => term.write(`\r\x1b[2Kdnsboot.js: ${label}: ${text}`);
  line("looking up the index record");
  const bytes = await fetchPayload(source, (done, count) => {
    line(`${done}/${count} records`);
    showStats();
  });
  line(`${kib(bytes.length)} from ${source.name}\r\n`);
  showStats();
  return bytes;
}

async function boot() {
  start.hidden = true;
  state.textContent = "fetching from DNS…";
  term.write("\r\n");
  const started = performance.now();
  try {
    const kernel = await download("kernel", config.kernel);
    const root = decodeImage(await download("userland", config.root));
    const seconds = ((performance.now() - started) / 1000).toFixed(1);
    term.write(`dnsboot.js: ${stats.queries} DNS queries in ${seconds} s; starting Linux in the emulator\r\n\r\n`);

    const emulator = new V86({
      wasm_path: "vendor/v86.wasm",
      bios: { url: "vendor/seabios.bin" },
      vga_bios: { url: "vendor/vgabios.bin" },
      bzimage: { buffer: kernel.buffer.slice(kernel.byteOffset, kernel.byteOffset + kernel.byteLength) },
      initrd: { buffer: root.buffer.slice(root.byteOffset, root.byteOffset + root.byteLength) },
      cmdline: "console=ttyS0 loglevel=3", // the emulated BIOS trips harmless ACPI errors
      memory_size: 256 * 1024 * 1024,
      disable_keyboard: true,
      disable_mouse: true,
      autostart: true,
    });
    emulator.add_listener("serial0-output-byte", (byte) => term.write(Uint8Array.of(byte)));
    term.onData((data) => emulator.serial0_send(data));
    term.focus();
    state.textContent = "running";
    state.className = "running";
    window.dnsdriveEmulator = emulator; // for poking at it from the console
  } catch (error) {
    term.write(`\r\n\x1b[1;31mdnsboot.js: ${error.message}\x1b[0m\r\n`);
    state.textContent = "failed";
    button.textContent = "↻  Try again";
    start.hidden = false;
  }
}

// Live SOA serial: poll while the tab is visible and flash when it moves.
if (config.serial) {
  const badge = document.getElementById("serial");
  const label = document.getElementById("serial-label");
  label.textContent = `${config.serial.zone} serial`;
  let last = null;
  const poll = async () => {
    if (document.hidden) return;
    try {
      const serial = await soaSerial(config.serial);
      badge.hidden = label.hidden = false;
      badge.textContent = serial.toLocaleString();
      if (last !== null && serial !== last) {
        badge.classList.add("tick");
        setTimeout(() => badge.classList.remove("tick"), 1200);
      }
      last = serial;
    } catch {
      // The readout is decoration; stay quiet if the zone is unreachable.
    }
  };
  poll();
  setInterval(poll, 3000);
  document.addEventListener("visibilitychange", poll);
}

button.addEventListener("click", boot);
if (new URLSearchParams(location.search).has("autoboot")) boot();
