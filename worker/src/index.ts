/**
 * dns-drive: an authoritative DNS server on Cloudflare Workers.
 *
 * It serves one zone over DNS-over-HTTPS (RFC 8484), answers QUERY, and
 * accepts dynamic UPDATE (RFC 2136) authenticated with TSIG (RFC 8945).
 *
 * This file is the stateless half: HTTP, message parsing, TSIG, and building
 * responses. The zone data lives in the ZoneStore Durable Object (zone.ts),
 * which is called exactly once per DNS request that needs it.
 */

import { TSIG_ERROR, signResponse, verifyRequest, type TsigKey, type TsigState } from "./tsig";
import {
  CLASS,
  FLAG,
  FormatError,
  OPCODE,
  RCODE,
  TYPE,
  Writer,
  canonicalRdata,
  inZone,
  nameFromText,
  parseMessage,
  soaMinimum,
  type Message,
  type Name,
  type Rr,
} from "./wire";
import type { AnswerRr, UpdateRr } from "./zone";

export { ZoneStore } from "./zone";

const DNS_MESSAGE = "application/dns-message";
/** A DNS message's length is a 16-bit quantity on every other transport. */
const MAX_MESSAGE = 65535;
/** The UDP payload size we advertise in our OPT record (RFC 6891 6.2.5). */
const EDNS_UDP_SIZE = 1232;

const ABOUT = `dns-drive: an authoritative DNS server on Cloudflare Workers.

This host speaks DNS over HTTPS (RFC 8484) at /dns-query:

  POST /dns-query        with a Content-Type: application/dns-message body
  GET  /dns-query?dns=   with the message base64url encoded

It answers queries for one zone and accepts RFC 2136 dynamic updates signed
with TSIG (RFC 8945, hmac-sha256). There is nothing else here.
`;

function text(body: string, status: number, headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", ...headers } });
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== "/dns-query") return text(ABOUT, url.pathname === "/" ? 200 : 404);

    // RFC 8484 section 4.1: the DNS message arrives either as the body of a
    // POST or in the "dns" parameter of a GET, base64url without padding.
    let message: Uint8Array;
    if (request.method === "GET" || request.method === "HEAD") {
      const param = url.searchParams.get("dns");
      if (!param) return text("missing dns parameter\n", 400);
      try {
        const b64 = param.replace(/-/g, "+").replace(/_/g, "/");
        message = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      } catch {
        return text("dns parameter is not valid base64url\n", 400);
      }
    } else if (request.method === "POST") {
      const type = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
      if (type !== DNS_MESSAGE) return text(`content-type must be ${DNS_MESSAGE}\n`, 415);
      if (Number(request.headers.get("content-length") ?? 0) > MAX_MESSAGE) return text("message too large\n", 413);
      message = new Uint8Array(await request.arrayBuffer());
    } else {
      return text("use GET or POST\n", 405, { allow: "GET, HEAD, POST" });
    }
    if (message.length > MAX_MESSAGE) return text("message too large\n", 413);

    const reply = await handleMessage(message, env);
    if (!reply) return text("not a DNS request\n", 400);

    // RFC 8484 section 5.1: a response may be cached by HTTP for no longer
    // than its smallest TTL. Signed and failed exchanges are never cached.
    const cacheable = request.method !== "POST" && reply.maxAge !== null;
    const headers: Record<string, string> = {
      "content-type": DNS_MESSAGE,
      "content-length": String(reply.bytes.length),
      "cache-control": cacheable ? `max-age=${reply.maxAge}` : "no-store",
    };
    // Let web pages read the zone (the browser demo fetches its kernel this
    // way). Only GET: a cross-origin POST, which is how updates arrive, is
    // not allowed from a browser.
    if (request.method !== "POST") headers["access-control-allow-origin"] = "*";
    return new Response(reply.bytes, { headers });
  },
} satisfies ExportedHandler<Env>;

// ---- Response building ------------------------------------------------------

interface OutRr {
  /** Owner in wire form, or null for "same as the question name". */
  owner: Uint8Array | null;
  type: number;
  ttl: number;
  rdata: Uint8Array;
}

interface Outcome {
  rcode: number;
  /** Authoritative Answer: set on answers that come from our zone data. */
  aa?: boolean;
  answers?: OutRr[];
  authority?: OutRr[];
}

/** EDNS(0) state of the request (RFC 6891), if it had an OPT record. */
interface Edns {
  /** The DO bit, which a response must copy (RFC 3225 section 3). */
  flags: number;
  badVersion: boolean;
}

interface Reply {
  bytes: Uint8Array;
  /** Smallest TTL in the response, or null if it must not be cached. */
  maxAge: number | null;
}

/**
 * Serialise a response to `req` (RFC 1035 section 4.1). The question section
 * is echoed; for an UPDATE that is the zone section, which is also what BIND
 * returns. `req` is null when the request could not be parsed, in which case
 * only a header is sent (RFC 2136 section 3.8 allows empty sections).
 */
function buildResponse(header: { id: number; flags: number }, req: Message | null, out: Outcome, edns: Edns | null): Writer {
  const answers = out.answers ?? [];
  const authority = out.authority ?? [];
  const w = new Writer(512 + answers.reduce((n, rr) => n + rr.rdata.length + 12, 0));

  // QR set, opcode copied, RA clear (we never recurse), RD copied for
  // queries as RFC 1035 asks. Only the low 4 bits of the RCODE fit here; the
  // rest (BADVERS) travels in the OPT record.
  const opcode = (header.flags >> 11) & 0xf;
  let flags = FLAG.QR | (opcode << 11) | (out.rcode & 0xf);
  if (out.aa) flags |= FLAG.AA;
  if (opcode === OPCODE.QUERY) flags |= header.flags & FLAG.RD;
  w.u16(header.id).u16(flags);
  w.u16(req?.questions.length ?? 0).u16(answers.length).u16(authority.length).u16(edns ? 1 : 0);

  for (const q of req?.questions ?? []) w.bytes(q.name.wire).u16(q.type).u16(q.cls);
  for (const rr of [...answers, ...authority]) {
    // The question name starts right after the 12-octet header, so an owner
    // equal to it is written as a compression pointer to offset 12
    // (RFC 1035 section 4.1.4). Other names are written in full.
    if (rr.owner) w.bytes(rr.owner);
    else w.u16(0xc00c);
    w.u16(rr.type).u16(CLASS.IN).u32(rr.ttl).u16(rr.rdata.length).bytes(rr.rdata);
  }
  if (edns) {
    // OPT pseudo-RR (RFC 6891 section 6.1.2): root owner, CLASS = our UDP
    // payload size, TTL = extended RCODE (upper 8 bits), version 0, flags.
    w.u8(0).u16(TYPE.OPT).u16(EDNS_UDP_SIZE);
    w.u32((((out.rcode >> 4) & 0xff) << 24) | (edns.flags & 0x8000)).u16(0);
  }
  return w;
}

// ---- Request handling -------------------------------------------------------

/** Handle one DNS message. Returns null if it is not something to answer. */
async function handleMessage(msg: Uint8Array, env: Env): Promise<Reply | null> {
  if (msg.length < 12) return null;
  const header = { id: ((msg[0] ?? 0) << 8) | (msg[1] ?? 0), flags: ((msg[2] ?? 0) << 8) | (msg[3] ?? 0) };
  if (header.flags & FLAG.QR) return null; // a response, not a request

  const now = Math.floor(Date.now() / 1000);
  const key: TsigKey = { name: nameFromText(env.TSIG_KEY_NAME), secret: env.TSIG_SECRET };
  const zone = nameFromText(env.ZONE_NAME);

  let req: Message | null = null;
  let tsig: TsigState | null = null;
  let edns: Edns | null = null;
  let out: Outcome;
  try {
    req = parseMessage(msg);
    edns = readEdns(req);
    tsig = await verifyRequest(msg, req, key, now);
    if (tsig && tsig.error !== TSIG_ERROR.NONE) {
      // RFC 8945 section 5.2: a request that fails TSIG is not processed.
      // It is answered NOTAUTH (FORMERR for an impossible MAC length).
      out = { rcode: tsig.rcode };
    } else if (edns?.badVersion) {
      out = { rcode: 16 }; // BADVERS, RFC 6891 section 6.1.3
    } else if (req.opcode === OPCODE.QUERY) {
      out = await handleQuery(req, zone, env);
    } else if (req.opcode === OPCODE.UPDATE) {
      out = await handleUpdate(msg, req, zone, tsig !== null, env);
    } else {
      out = { rcode: RCODE.NOTIMP };
    }
  } catch (e) {
    if (e instanceof FormatError) {
      out = { rcode: RCODE.FORMERR };
    } else {
      console.error(JSON.stringify({ message: "request failed", error: e instanceof Error ? e.message : String(e) }));
      out = { rcode: RCODE.SERVFAIL };
    }
  }

  const response = buildResponse(header, req, out, edns);
  if (tsig) return { bytes: await signResponse(response, tsig, key, now), maxAge: null };

  const ttls = [...(out.answers ?? []), ...(out.authority ?? [])].map((rr) => rr.ttl);
  const ok = out.rcode === RCODE.NOERROR || out.rcode === RCODE.NXDOMAIN;
  return { bytes: response.finish(), maxAge: ok && ttls.length > 0 ? Math.min(...ttls) : null };
}

/** Find the OPT pseudo-RR, if any (RFC 6891 section 6.1.1: at most one). */
function readEdns(req: Message): Edns | null {
  const opts = req.sections[2].filter((rr) => rr.type === TYPE.OPT);
  if (opts.length > 1) throw new FormatError("more than one OPT record");
  const opt = opts[0];
  if (!opt) return null;
  if (opt.name.wire.length !== 1) throw new FormatError("OPT owner must be the root");
  const version = (opt.ttl >>> 16) & 0xff;
  return { flags: opt.ttl & 0xffff, badVersion: version !== 0 };
}

function zoneStub(env: Env, zone: Name) {
  // One object per zone, addressed by the zone's canonical name.
  return env.ZONE.getByName(zone.key);
}

/** Standard query (RFC 1034 section 4.3.2, RFC 1035 section 4.1). */
async function handleQuery(req: Message, zone: Name, env: Env): Promise<Outcome> {
  const q = req.questions[0];
  if (!q || req.questions.length !== 1) return { rcode: RCODE.FORMERR };
  // We are authoritative for one zone in class IN and offer no recursion and
  // no zone transfers: everything else is refused.
  if (q.cls !== CLASS.IN || !inZone(q.name.key, zone.key)) return { rcode: RCODE.REFUSED };
  if (q.type === TYPE.AXFR || q.type === TYPE.IXFR) return { rcode: RCODE.REFUSED };

  const result = await zoneStub(env, zone).query(env.ZONE_NAME, q.name.key, q.type);
  const answers: AnswerRr[] = result.answers;
  // Negative answers carry the SOA in the authority section, with the TTL
  // capped by the SOA MINIMUM field (RFC 2308 section 3).
  const authority: OutRr[] = result.soa
    ? [{ owner: zone.wire, type: TYPE.SOA, ttl: Math.min(result.soa.ttl, soaMinimum(result.soa.rdata)), rdata: result.soa.rdata }]
    : [];
  return { rcode: result.rcode, aa: true, answers, authority };
}

/**
 * Dynamic update (RFC 2136 section 3). This does the parts that need no zone
 * data, then hands the prerequisite and update records to the zone object,
 * which runs sections 3.2 to 3.4 atomically and returns the RCODE.
 */
async function handleUpdate(msg: Uint8Array, req: Message, zone: Name, signed: boolean, env: Env): Promise<Outcome> {
  // Section 3.1: the zone section must hold exactly one record of type SOA
  // (else FORMERR) and must name a zone we are authoritative for (else NOTAUTH).
  const z = req.questions[0];
  if (!z || req.questions.length !== 1 || z.type !== TYPE.SOA) return { rcode: RCODE.FORMERR };
  if (z.cls !== CLASS.IN || z.name.key !== zone.key) return { rcode: RCODE.NOTAUTH };

  // Section 3.3: permission. Only requests signed with our TSIG key may
  // update the zone. A bad signature never gets this far (it was answered
  // NOTAUTH); a missing one is REFUSED, like BIND's allow-update { key ...; }.
  if (!signed) return { rcode: RCODE.REFUSED };

  const convert = (rr: Rr): UpdateRr => ({
    key: rr.name.key,
    type: rr.type,
    cls: rr.cls,
    ttl: rr.ttl,
    // Records that carry data (zone class always; class NONE when it names
    // one RR to delete) have their RDATA validated and canonicalised here,
    // FORMERR if malformed, because decompressing names needs the whole
    // message. Anything else is passed through for the zone object's checks.
    rdata:
      rr.cls === CLASS.IN || (rr.cls === CLASS.NONE && rr.rdataLen > 0)
        ? canonicalRdata(msg, rr)
        : msg.slice(rr.rdataPos, rr.rdataPos + rr.rdataLen),
  });
  const prereqs = req.sections[0].map(convert);
  const updates = req.sections[1].map(convert);

  return { rcode: await zoneStub(env, zone).update(env.ZONE_NAME, prereqs, updates) };
}
