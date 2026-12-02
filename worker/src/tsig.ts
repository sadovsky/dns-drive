/**
 * TSIG, secret key transaction authentication for DNS (RFC 8945), with the
 * one algorithm we support: hmac-sha256. HMAC is done with WebCrypto.
 */

import { CLASS, FormatError, RCODE, TYPE, Writer, nameFromText, nameKey, readName, type Message, type Name } from "./wire";

/** TSIG error codes carried in the TSIG RR's Error field (RFC 8945 section 3). */
export const TSIG_ERROR = { NONE: 0, BADSIG: 16, BADKEY: 17, BADTIME: 18, BADTRUNC: 22 } as const;

const ALGORITHM = nameFromText("hmac-sha256");
const MAC_LENGTH = 32;
/** Fudge we put on our own signatures, in seconds (RFC 8945 recommends 300). */
const FUDGE = 300;

export interface TsigKey {
  name: Name;
  /** The shared secret, base64 encoded. */
  secret: string;
}

/** What we learned from the TSIG record of a request. */
export interface TsigState {
  /** TSIG_ERROR.NONE if the request is authentic, else why it is not. */
  error: number;
  /** The RCODE to answer with when `error` is set: NOTAUTH, or FORMERR. */
  rcode: number;
  /** Key and algorithm names exactly as the client sent them, lower-cased. */
  keyName: Uint8Array;
  algorithm: Uint8Array;
  /** The request's MAC; the response's MAC is computed over it too. */
  mac: Uint8Array;
  timeSigned: number;
}

// Imported CryptoKeys, by base64 secret. This is configuration, not request
// state, so keeping it for the life of the isolate is safe.
const imported = new Map<string, Promise<CryptoKey>>();

function hmacKey(secret: string): Promise<CryptoKey> {
  let key = imported.get(secret);
  if (!key) {
    const raw = Uint8Array.from(atob(secret.trim()), (c) => c.charCodeAt(0));
    key = crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    imported.set(secret, key);
  }
  return key;
}

async function hmac(secret: string, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret), data));
}

/** Lower-cased copy of an uncompressed wire name: its canonical form. */
function canonicalName(wire: Uint8Array): Uint8Array {
  const out = wire.slice();
  let pos = 0;
  for (;;) {
    const n = out[pos] ?? 0;
    if (n === 0) return out;
    for (let i = pos + 1; i <= pos + n; i++) {
      const c = out[i] ?? 0;
      if (c >= 0x41 && c <= 0x5a) out[i] = c + 0x20;
    }
    pos += 1 + n;
  }
}

/**
 * The "TSIG variables" that are digested after the message (RFC 8945 section
 * 4.3.3): key name, CLASS ANY, TTL 0, algorithm name, time signed, fudge,
 * error and other data. Names are in canonical form.
 */
function variables(
  out: Writer,
  keyName: Uint8Array,
  algorithm: Uint8Array,
  time: number,
  fudge: number,
  error: number,
  other: Uint8Array,
): void {
  out.bytes(keyName).u16(CLASS.ANY).u32(0).bytes(algorithm);
  out.u48(time).u16(fudge).u16(error).u16(other.length).bytes(other);
}

/**
 * Check the TSIG of a request (RFC 8945 section 5.2). Returns null if the
 * request carries none. Throws FormatError if the record is misplaced or
 * malformed (section 5.2: the TSIG must be the last record of the additional
 * section and there must be only one).
 *
 * The checks run in the order of the RFC: key (5.2.1, BADKEY), then MAC
 * (5.2.2, BADSIG), then truncation policy (5.2.4, BADTRUNC), then time
 * (5.2.3, BADTIME). Time is only looked at once the MAC is known to be good.
 */
export async function verifyRequest(msg: Uint8Array, parsed: Message, key: TsigKey, now: number): Promise<TsigState | null> {
  const additional = parsed.sections[2];
  const all = parsed.sections.flat();
  const count = all.filter((rr) => rr.type === TYPE.TSIG).length;
  if (count === 0) return null;
  const rr = additional[additional.length - 1];
  if (count > 1 || !rr || rr.type !== TYPE.TSIG) throw new FormatError("misplaced TSIG record");
  if (rr.cls !== CLASS.ANY || rr.ttl !== 0) throw new FormatError("TSIG must have class ANY and TTL 0");

  // TSIG RDATA (section 4.2): algorithm name, 48-bit time signed, fudge,
  // MAC size, MAC, original ID, error, other len, other data.
  const end = rr.rdataPos + rr.rdataLen;
  const { wire: algRaw, next } = readName(msg, rr.rdataPos);
  if (next + 10 > end) throw new FormatError("short TSIG rdata");
  const view = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
  const timeSigned = view.getUint16(next) * 0x100000000 + view.getUint32(next + 2);
  const fudge = view.getUint16(next + 6);
  const macLen = view.getUint16(next + 8);
  const macEnd = next + 10 + macLen;
  if (macEnd + 6 > end) throw new FormatError("short TSIG rdata");
  const mac = msg.slice(next + 10, macEnd);
  const originalId = view.getUint16(macEnd);
  const error = view.getUint16(macEnd + 2);
  const otherLen = view.getUint16(macEnd + 4);
  if (macEnd + 6 + otherLen !== end) throw new FormatError("bad TSIG other data length");
  const other = msg.subarray(macEnd + 6, end);

  const state: TsigState = {
    error: TSIG_ERROR.NONE,
    rcode: RCODE.NOTAUTH,
    keyName: canonicalName(rr.name.wire),
    algorithm: canonicalName(algRaw),
    mac,
    timeSigned,
  };

  // 5.2.1: we must know the key, and it must be for this algorithm.
  if (rr.name.key !== key.name.key || nameKey(algRaw) !== ALGORITHM.key) {
    state.error = TSIG_ERROR.BADKEY;
    return state;
  }

  // 5.2.2.1: a MAC longer than the hash output, or shorter than half of it
  // (16 octets here), is a format error. Like BIND we still attach an
  // (unsigned) TSIG to that FORMERR, saying BADSIG. Anything in between is a
  // truncated MAC, which is compared over the length that was sent.
  if (macLen > MAC_LENGTH || macLen < MAC_LENGTH / 2) {
    state.error = TSIG_ERROR.BADSIG;
    state.rcode = RCODE.FORMERR;
    return state;
  }

  // 5.2.2 with 4.3.2: the digest of a request covers the message as it was
  // before the TSIG RR was added (so ARCOUNT is one less and the ID is the
  // original ID), followed by the TSIG variables.
  const data = new Writer(rr.start + 128);
  data.bytes(msg.subarray(0, rr.start));
  data.patch16(0, originalId);
  data.patch16(10, additional.length - 1);
  variables(data, state.keyName, state.algorithm, timeSigned, fudge, error, other);
  const expected = await hmac(key.secret, data.view());
  if (!crypto.subtle.timingSafeEqual(expected.subarray(0, macLen), mac)) {
    state.error = TSIG_ERROR.BADSIG;
    return state;
  }

  // 5.2.4: a truncated MAC that verifies is still subject to local policy.
  // Ours, like BIND's default, is to accept full-length MACs only.
  if (macLen < MAC_LENGTH) {
    state.error = TSIG_ERROR.BADTRUNC;
    return state;
  }

  // 5.2.3: the time signed must be within fudge seconds of our clock.
  if (Math.abs(now - timeSigned) > fudge) state.error = TSIG_ERROR.BADTIME;
  return state;
}

/**
 * Append a TSIG record to a finished response (RFC 8945 section 5.3) and
 * return the complete message.
 *
 * - Normally the response is signed. Its digest starts with the request MAC,
 *   prefixed by its length (section 4.3.1), then the response as it is before
 *   the TSIG RR is added, then the TSIG variables.
 * - After BADKEY or BADSIG the response must NOT be signed (section 5.3.2):
 *   the TSIG RR carries the error and an empty MAC.
 * - After BADTIME the response IS signed, with the client's time signed and
 *   our own clock as 6 octets of other data (sections 5.2.3 and 5.3.2).
 * - After BADTRUNC the response is signed too, with a full-length MAC.
 */
export async function signResponse(response: Writer, state: TsigState, key: TsigKey, now: number): Promise<Uint8Array> {
  const unsigned = state.error === TSIG_ERROR.BADKEY || state.error === TSIG_ERROR.BADSIG;
  const badTime = state.error === TSIG_ERROR.BADTIME;
  const time = badTime ? state.timeSigned : now;
  const other = badTime ? new Writer(6).u48(now).finish() : new Uint8Array(0);

  let mac: Uint8Array = new Uint8Array(0);
  if (!unsigned) {
    const data = new Writer(response.length + state.mac.length + 128);
    data.u16(state.mac.length).bytes(state.mac);
    data.bytes(response.view());
    variables(data, state.keyName, state.algorithm, time, FUDGE, state.error, other);
    mac = await hmac(key.secret, data.view());
  }

  const view = response.view();
  const id = ((view[0] ?? 0) << 8) | (view[1] ?? 0);
  const arcount = ((view[10] ?? 0) << 8) | (view[11] ?? 0);
  const rdata = new Writer(96 + other.length);
  rdata.bytes(state.algorithm).u48(time).u16(FUDGE).u16(mac.length).bytes(mac);
  rdata.u16(id).u16(state.error).u16(other.length).bytes(other);

  response.bytes(state.keyName).u16(TYPE.TSIG).u16(CLASS.ANY).u32(0).u16(rdata.length).bytes(rdata.view());
  response.patch16(10, arcount + 1);
  return response.finish();
}
