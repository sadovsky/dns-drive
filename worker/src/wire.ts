/**
 * DNS wire format (RFC 1035 section 4): just enough parsing and serialising
 * for an authoritative server that speaks QUERY, UPDATE (RFC 2136) and TSIG
 * (RFC 8945). No dependencies.
 */

// ---- Constants -------------------------------------------------------------

/** RR TYPEs (RFC 1035 3.2.2 and the IANA registry). */
export const TYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  TXT: 16,
  AAAA: 28,
  OPT: 41,
  TKEY: 249,
  TSIG: 250,
  IXFR: 251,
  AXFR: 252,
  MAILB: 253,
  MAILA: 254,
  ANY: 255,
} as const;

/** RR CLASSes. NONE (254) only has meaning in UPDATE (RFC 2136 section 1.3). */
export const CLASS = { IN: 1, NONE: 254, ANY: 255 } as const;

export const OPCODE = { QUERY: 0, UPDATE: 5 } as const;

/** RCODEs: RFC 1035 4.1.1 for 0-5, RFC 2136 section 1.3 for 6-10. */
export const RCODE = {
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5,
  YXDOMAIN: 6,
  YXRRSET: 7,
  NXRRSET: 8,
  NOTAUTH: 9,
  NOTZONE: 10,
} as const;

/** Header flag bits within the 16-bit flags word (RFC 1035 4.1.1). */
export const FLAG = { QR: 0x8000, AA: 0x0400, TC: 0x0200, RD: 0x0100, RA: 0x0080 } as const;

/** Thrown for anything that should be answered with FORMERR. */
export class FormatError extends Error {}

// ---- Names -----------------------------------------------------------------

/**
 * A domain name. `wire` is the uncompressed wire form with the sender's
 * letter case preserved (so the question can be echoed exactly). `key` is the
 * canonical form used for comparison and as the storage key, see nameKey().
 */
export interface Name {
  wire: Uint8Array;
  key: string;
}

/**
 * Read a possibly compressed name (RFC 1035 4.1.4) starting at `pos`.
 * Returns the uncompressed wire form and the offset just past the name in the
 * original stream. Compression pointers must point strictly backwards, which
 * both matches the RFC ("a prior occurrence") and makes loops impossible.
 */
export function readName(msg: Uint8Array, pos: number): { wire: Uint8Array; next: number } {
  const out = new Uint8Array(255);
  let len = 0;
  let next = -1;
  let limit = pos; // a pointer may only target offsets below this
  for (;;) {
    const b = msg[pos];
    if (b === undefined) throw new FormatError("truncated name");
    if ((b & 0xc0) === 0xc0) {
      const lo = msg[pos + 1];
      if (lo === undefined) throw new FormatError("truncated compression pointer");
      const target = ((b & 0x3f) << 8) | lo;
      if (target >= limit) throw new FormatError("forward compression pointer");
      if (next < 0) next = pos + 2;
      pos = limit = target;
    } else if ((b & 0xc0) !== 0) {
      throw new FormatError("unsupported label type");
    } else {
      // An ordinary label of b bytes; b == 0 is the root label and ends the name.
      if (pos + 1 + b > msg.length) throw new FormatError("truncated label");
      if (len + 1 + b > 255) throw new FormatError("name longer than 255 octets");
      out.set(msg.subarray(pos, pos + 1 + b), len);
      len += 1 + b;
      pos += 1 + b;
      if (b === 0) break;
    }
  }
  return { wire: out.slice(0, len), next: next < 0 ? pos : next };
}

/**
 * Canonical key for a name: labels lower-cased (names compare case
 * insensitively, RFC 1035 2.3.3) and written most significant first, joined
 * with ".". For example c00001f.root.dnsdrive.test becomes
 * "test.dnsdrive.root.c00001f". Any byte outside [a-z0-9_-] is escaped as
 * \DDD, so "." only ever appears as a label separator.
 *
 * The reversed order makes "everything at or below this name" a contiguous
 * range in a plain string index, which is what the NXDOMAIN versus NODATA
 * decision needs (a name with no records but with descendants exists).
 */
export function nameKey(wire: Uint8Array): string {
  const labels: string[] = [];
  let pos = 0;
  for (;;) {
    const n = wire[pos] ?? 0;
    if (n === 0) break;
    let s = "";
    for (let i = pos + 1; i <= pos + n; i++) {
      let c = wire[i] ?? 0;
      if (c >= 0x41 && c <= 0x5a) c += 0x20;
      const plain = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x5f;
      s += plain ? String.fromCharCode(c) : "\\" + c.toString().padStart(3, "0");
    }
    labels.push(s);
    pos += 1 + n;
  }
  return labels.reverse().join(".");
}

/** True if the name with key `key` is the zone apex `zoneKey` or below it. */
export function inZone(key: string, zoneKey: string): boolean {
  return zoneKey === "" || key === zoneKey || key.startsWith(zoneKey + ".");
}

/** Wire form of a name given in the usual dotted text form (config values). */
export function nameFromText(text: string): Name {
  const w = new Writer(64);
  for (const label of text.split(".")) {
    if (label === "") continue;
    const bytes = new TextEncoder().encode(label);
    if (bytes.length > 63) throw new Error(`label too long in ${text}`);
    w.u8(bytes.length);
    w.bytes(bytes);
  }
  w.u8(0);
  const wire = w.finish();
  if (wire.length > 255) throw new Error(`name too long: ${text}`);
  return { wire, key: nameKey(wire) };
}

/** Lower-case the ASCII letters of an uncompressed wire name, in place. */
function lowerName(wire: Uint8Array): Uint8Array {
  let pos = 0;
  for (;;) {
    const n = wire[pos] ?? 0;
    if (n === 0) return wire;
    for (let i = pos + 1; i <= pos + n; i++) {
      const c = wire[i] ?? 0;
      if (c >= 0x41 && c <= 0x5a) wire[i] = c + 0x20;
    }
    pos += 1 + n;
  }
}

// ---- Messages --------------------------------------------------------------

export interface Question {
  name: Name;
  type: number;
  cls: number;
}

export interface Rr {
  name: Name;
  type: number;
  cls: number;
  ttl: number;
  /** Offset of the record's owner name in the message (TSIG needs it). */
  start: number;
  /** Offset and length of the RDATA in the message. */
  rdataPos: number;
  rdataLen: number;
}

export interface Message {
  id: number;
  flags: number;
  opcode: number;
  /** Question section; called the Zone section in an UPDATE. */
  questions: Question[];
  /** Answer / Authority / Additional; Prerequisite / Update / Additional in an UPDATE. */
  sections: [Rr[], Rr[], Rr[]];
}

function u16(msg: Uint8Array, pos: number): number {
  if (pos + 2 > msg.length) throw new FormatError("truncated message");
  return ((msg[pos] ?? 0) << 8) | (msg[pos + 1] ?? 0);
}

function u32(msg: Uint8Array, pos: number): number {
  return u16(msg, pos) * 0x10000 + u16(msg, pos + 2);
}

/** Parse a whole message (RFC 1035 4.1). Throws FormatError when malformed. */
export function parseMessage(msg: Uint8Array): Message {
  if (msg.length < 12) throw new FormatError("message shorter than a header");
  const flags = u16(msg, 2);
  const counts = [u16(msg, 4), u16(msg, 6), u16(msg, 8), u16(msg, 10)];
  let pos = 12;

  const questions: Question[] = [];
  for (let i = 0; i < (counts[0] ?? 0); i++) {
    const { wire, next } = readName(msg, pos);
    questions.push({ name: { wire, key: nameKey(wire) }, type: u16(msg, next), cls: u16(msg, next + 2) });
    pos = next + 4;
  }

  const sections: [Rr[], Rr[], Rr[]] = [[], [], []];
  for (let s = 0; s < 3; s++) {
    for (let i = 0; i < (counts[s + 1] ?? 0); i++) {
      const start = pos;
      const { wire, next } = readName(msg, pos);
      const rdataLen = u16(msg, next + 8);
      const rdataPos = next + 10;
      if (rdataPos + rdataLen > msg.length) throw new FormatError("truncated rdata");
      sections[s]?.push({
        name: { wire, key: nameKey(wire) },
        type: u16(msg, next),
        cls: u16(msg, next + 2),
        ttl: u32(msg, next + 4),
        start,
        rdataPos,
        rdataLen,
      });
      pos = rdataPos + rdataLen;
    }
  }
  if (pos !== msg.length) throw new FormatError("trailing bytes after the last record");
  return { id: u16(msg, 0), flags, opcode: (flags >> 11) & 0xf, questions, sections };
}

// ---- RDATA -----------------------------------------------------------------

/**
 * Layout of the RDATA of the types that embed domain names. "N" is a name and
 * a digit string is that many fixed octets. Senders are allowed to compress
 * these names (RFC 1035 for the original types; RFC 3597 section 4 lists the
 * later types that a receiver must still be prepared to decompress), so they
 * cannot be stored as received.
 */
const NAME_RDATA: Record<number, (string | number)[]> = {
  2: ["N"], // NS
  3: ["N"], // MD
  4: ["N"], // MF
  5: ["N"], // CNAME
  6: ["N", "N", 20], // SOA: mname rname serial refresh retry expire minimum
  7: ["N"], // MB
  8: ["N"], // MG
  9: ["N"], // MR
  12: ["N"], // PTR
  14: ["N", "N"], // MINFO
  15: [2, "N"], // MX
  17: ["N", "N"], // RP
  18: [2, "N"], // AFSDB
  21: [2, "N"], // RT
  33: [6, "N"], // SRV
  36: [2, "N"], // KX
  39: ["N"], // DNAME
};

/**
 * Turn the RDATA of `rr` into the form we store and compare: embedded names
 * are decompressed and lower-cased, so that the RRset comparisons RFC 2136
 * asks for (sections 3.2.3 and 3.4.2.x, which are case insensitive for names)
 * become plain byte comparisons. Types we do not know are opaque (RFC 3597).
 * A few common types get a basic shape check. Throws FormatError.
 */
export function canonicalRdata(msg: Uint8Array, rr: Rr): Uint8Array {
  const end = rr.rdataPos + rr.rdataLen;
  const raw = msg.subarray(rr.rdataPos, end);
  const layout = NAME_RDATA[rr.type];
  if (layout) {
    const out = new Writer(rr.rdataLen + 32);
    let pos = rr.rdataPos;
    for (const part of layout) {
      if (part === "N") {
        const { wire, next } = readName(msg, pos);
        out.bytes(lowerName(wire));
        pos = next;
      } else {
        const n = part as number;
        if (pos + n > end) throw new FormatError("rdata too short");
        out.bytes(msg.subarray(pos, pos + n));
        pos += n;
      }
      if (pos > end) throw new FormatError("name runs past the end of the rdata");
    }
    if (pos !== end) throw new FormatError("rdata has trailing bytes");
    return out.finish();
  }
  if (rr.type === TYPE.A && raw.length !== 4) throw new FormatError("A rdata must be 4 octets");
  if (rr.type === TYPE.AAAA && raw.length !== 16) throw new FormatError("AAAA rdata must be 16 octets");
  if (rr.type === TYPE.TXT) {
    // One or more <character-string>s that exactly fill the RDATA (RFC 1035 3.3.14).
    if (raw.length === 0) throw new FormatError("empty TXT rdata");
    let p = 0;
    while (p < raw.length) p += 1 + (raw[p] ?? 0);
    if (p !== raw.length) throw new FormatError("TXT string runs past the end of the rdata");
  }
  return raw.slice();
}

/** The SERIAL field of canonical SOA rdata: 20 octets from the end. */
export function soaSerial(rdata: Uint8Array): number {
  return u32(rdata, rdata.length - 20);
}

/** The MINIMUM field of canonical SOA rdata: the negative-caching TTL (RFC 2308). */
export function soaMinimum(rdata: Uint8Array): number {
  return u32(rdata, rdata.length - 4);
}

// ---- Writing ---------------------------------------------------------------

/** A growable big-endian byte buffer. */
export class Writer {
  private buf: Uint8Array;
  length = 0;

  constructor(capacity = 512) {
    this.buf = new Uint8Array(capacity);
  }

  private room(n: number): void {
    if (this.length + n <= this.buf.length) return;
    const bigger = new Uint8Array(Math.max(this.buf.length * 2, this.length + n));
    bigger.set(this.buf.subarray(0, this.length));
    this.buf = bigger;
  }

  u8(v: number): this {
    this.room(1);
    this.buf[this.length++] = v & 0xff;
    return this;
  }

  u16(v: number): this {
    return this.u8(v >>> 8).u8(v);
  }

  u32(v: number): this {
    return this.u16(v >>> 16).u16(v);
  }

  /** 48-bit integer, as used for TSIG timestamps. */
  u48(v: number): this {
    return this.u16(Math.floor(v / 0x100000000)).u32(v >>> 0);
  }

  bytes(b: Uint8Array): this {
    this.room(b.length);
    this.buf.set(b, this.length);
    this.length += b.length;
    return this;
  }

  /** Overwrite a 16-bit value written earlier (section counts). */
  patch16(pos: number, v: number): void {
    this.buf[pos] = (v >>> 8) & 0xff;
    this.buf[pos + 1] = v & 0xff;
  }

  /** A view of what has been written so far (not a copy). */
  view(): Uint8Array {
    return this.buf.subarray(0, this.length);
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.length);
  }
}
