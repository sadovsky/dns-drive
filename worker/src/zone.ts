/**
 * ZoneStore: the Durable Object that holds one DNS zone in SQLite and
 * implements the two operations that need the data: answering a question and
 * applying an RFC 2136 UPDATE atomically.
 *
 * The Worker in front of it does everything that does not need the data
 * (HTTP, message parsing, TSIG), so each DNS request costs exactly one call
 * into this object and the object's single thread only does index lookups.
 */

import { DurableObject } from "cloudflare:workers";
import { CLASS, RCODE, TYPE, inZone, nameFromText, nameKey, soaSerial, Writer } from "./wire";

/** One record of an UPDATE's Prerequisite or Update section, already parsed. */
export interface UpdateRr {
  /** Canonical owner name key, see nameKey(). */
  key: string;
  type: number;
  cls: number;
  ttl: number;
  /** Canonical RDATA (see canonicalRdata()); empty when RDLENGTH was 0. */
  rdata: Uint8Array;
}

export interface AnswerRr {
  /** Owner name in wire form, or null when it is the question name. */
  owner: Uint8Array | null;
  type: number;
  ttl: number;
  rdata: Uint8Array;
}

export interface QueryResult {
  rcode: number;
  answers: AnswerRr[];
  /** The apex SOA, present when the answer is NXDOMAIN or NODATA. */
  soa: { ttl: number; rdata: Uint8Array } | null;
}

type Row = { type: number; ttl: number; rdata: ArrayBuffer };

/** How many CNAMEs we follow inside the zone before giving up. */
const MAX_CNAME_CHAIN = 8;

/** Defaults for the SOA and NS that are created with the zone. */
const SOA_TTL = 60;
const SOA_TIMERS = { refresh: 3600, retry: 600, expire: 86400, minimum: 60 };

/** SQLite binds BLOBs from ArrayBuffers; give it exactly the bytes of `b`. */
function blob(b: Uint8Array): ArrayBuffer {
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Serial number comparison "s1 > s2" in RFC 1982 sequence space arithmetic. */
function serialGreater(s1: number, s2: number): boolean {
  return s1 !== s2 && ((s1 - s2) >>> 0) < 0x80000000;
}

/**
 * Meta and pseudo types that can never be stored: QTYPEs (IXFR, AXFR, MAILB,
 * MAILA, ANY), TKEY and TSIG, OPT, and the reserved type 0.
 */
function isMetaType(type: number): boolean {
  return type === 0 || type === TYPE.OPT || (type >= TYPE.TKEY && type <= TYPE.ANY);
}

export class ZoneStore extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  /** Key of the apex once we know the SOA and NS exist (rebuilt on demand). */
  private apexKey: string | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    // One row per resource record, clustered by (owner, type), so reading an
    // RRset is a single B-tree seek that lands on the data itself. `name` is
    // the reversed canonical key from nameKey(); `seq` only tells the records
    // of one RRset apart. Every record of an RRset carries the same TTL
    // (RFC 2181 section 5.2). rdata is a BLOB of up to 65,535 bytes.
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS rr (
        name  TEXT    NOT NULL,
        type  INTEGER NOT NULL,
        seq   INTEGER NOT NULL,
        ttl   INTEGER NOT NULL,
        rdata BLOB    NOT NULL,
        PRIMARY KEY (name, type, seq)
      ) WITHOUT ROWID
    `);
  }

  // ---- Small storage helpers ----------------------------------------------

  private rrset(key: string, type: number): Row[] {
    return this.sql.exec<Row>("SELECT type, ttl, rdata FROM rr WHERE name = ? AND type = ?", key, type).toArray();
  }

  private rrsetExists(key: string, type: number): boolean {
    return this.sql.exec("SELECT 1 FROM rr WHERE name = ? AND type = ? LIMIT 1", key, type).toArray().length > 0;
  }

  /** "Name is in use": it owns at least one RR (RFC 2136 section 2.4.4). */
  private nameInUse(key: string): boolean {
    return this.sql.exec("SELECT 1 FROM rr WHERE name = ? LIMIT 1", key).toArray().length > 0;
  }

  /**
   * True if the name owns records or has descendants that do. A name with
   * only descendants (an "empty non-terminal") exists, so it gets NODATA and
   * not NXDOMAIN (RFC 8020). Descendant keys are exactly those in
   * [key + ".", key + "/"), since "/" is the character after ".".
   */
  private nameExists(key: string): boolean {
    return (
      this.nameInUse(key) ||
      this.sql.exec("SELECT 1 FROM rr WHERE name >= ? AND name < ? LIMIT 1", key + ".", key + "/").toArray().length > 0
    );
  }

  private insert(key: string, type: number, ttl: number, rdata: Uint8Array): void {
    this.sql.exec(
      `INSERT INTO rr (name, type, seq, ttl, rdata)
       SELECT ?1, ?2, COALESCE((SELECT MAX(seq) FROM rr WHERE name = ?1 AND type = ?2), -1) + 1, ?3, ?4`,
      key,
      type,
      ttl,
      blob(rdata),
    );
  }

  /** Run a statement that modifies rows and say whether it changed anything. */
  private write(query: string, ...bindings: (string | number | ArrayBuffer)[]): boolean {
    const cursor = this.sql.exec(query, ...bindings);
    cursor.toArray();
    return cursor.rowsWritten > 0;
  }

  /**
   * Make sure the zone has its apex SOA and NS. They are synthesized the first
   * time the zone is touched and from then on are ordinary rows, which is what
   * lets UPDATE treat them the way RFC 2136 section 3.4.2 describes.
   */
  private ensureApex(zoneName: string): string {
    const zone = nameFromText(zoneName);
    if (this.apexKey === zone.key) return zone.key;
    if (!this.rrsetExists(zone.key, TYPE.SOA)) {
      const ns = nameFromText(`ns.${zoneName}`).wire;
      const soa = new Writer(128)
        .bytes(ns)
        .bytes(nameFromText(`hostmaster.${zoneName}`).wire)
        .u32(1) // serial
        .u32(SOA_TIMERS.refresh)
        .u32(SOA_TIMERS.retry)
        .u32(SOA_TIMERS.expire)
        .u32(SOA_TIMERS.minimum)
        .finish();
      this.ctx.storage.transactionSync(() => {
        this.insert(zone.key, TYPE.SOA, SOA_TTL, soa);
        if (!this.rrsetExists(zone.key, TYPE.NS)) this.insert(zone.key, TYPE.NS, SOA_TTL, ns);
      });
    }
    this.apexKey = zone.key;
    return zone.key;
  }

  private soa(zoneKey: string): { ttl: number; rdata: Uint8Array } {
    const row = this.rrset(zoneKey, TYPE.SOA)[0];
    if (!row) throw new Error("zone has no SOA");
    return { ttl: row.ttl, rdata: new Uint8Array(row.rdata) };
  }

  // ---- QUERY ---------------------------------------------------------------

  /**
   * Look up one question (RFC 1034 section 4.3.2, for a server with a single
   * zone, no delegations and no wildcards). The caller has already checked
   * that the name is inside the zone.
   *
   * The common case, an RRset that exists, is one indexed SELECT.
   */
  query(zoneName: string, qkey: string, qtype: number): QueryResult {
    const zoneKey = this.ensureApex(zoneName);
    const answers: AnswerRr[] = [];
    let key = qkey;
    let owner: Uint8Array | null = null;

    for (let hop = 0; hop <= MAX_CNAME_CHAIN; hop++) {
      // The wanted type, plus a CNAME if there is one (step 3a: a CNAME at
      // the name answers every type except CNAME itself and ANY).
      const rows =
        qtype === TYPE.ANY
          ? this.sql.exec<Row>("SELECT type, ttl, rdata FROM rr WHERE name = ?", key).toArray()
          : this.sql
              .exec<Row>("SELECT type, ttl, rdata FROM rr WHERE name = ? AND type IN (?, ?)", key, qtype, TYPE.CNAME)
              .toArray();
      const wanted = rows.filter((r) => qtype === TYPE.ANY || r.type === qtype);
      const use = wanted.length > 0 ? wanted : rows;
      for (const r of use) answers.push({ owner, type: r.type, ttl: r.ttl, rdata: new Uint8Array(r.rdata) });
      if (wanted.length > 0) return { rcode: RCODE.NOERROR, answers, soa: null };
      if (use.length === 0) break;

      // Only a CNAME here: restart the lookup at its target if that is ours.
      const target = new Uint8Array(use[0]?.rdata ?? new ArrayBuffer(1));
      const targetKey = nameKey(target);
      if (!inZone(targetKey, zoneKey)) return { rcode: RCODE.NOERROR, answers, soa: null };
      key = targetKey;
      owner = target;
    }

    // Nothing of that type at the (final) name. Name Error if the name does
    // not exist at all, otherwise "no data"; both carry the SOA so that the
    // answer can be cached negatively (RFC 2308 sections 2.1 and 2.2).
    const rcode = this.nameExists(key) ? RCODE.NOERROR : RCODE.NXDOMAIN;
    return { rcode, answers, soa: this.soa(zoneKey) };
  }

  // ---- UPDATE --------------------------------------------------------------

  /**
   * Apply an UPDATE: RFC 2136 sections 3.2 (prerequisites), 3.4.1 (prescan)
   * and 3.4.2 (update), in that order, returning the RCODE.
   *
   * Everything here is synchronous, so no other request can run in between,
   * and the writes are wrapped in one SQLite transaction: either the whole
   * update is applied or (on an error part-way) none of it (section 3.7).
   * The caller has already authenticated the request and checked the Zone
   * section (section 3.1).
   */
  update(zoneName: string, prereqs: UpdateRr[], updates: UpdateRr[]): number {
    const zoneKey = this.ensureApex(zoneName);
    return this.ctx.storage.transactionSync(() => {
      const rcode = this.checkPrerequisites(zoneKey, prereqs);
      if (rcode !== RCODE.NOERROR) return rcode;
      const scan = this.prescan(zoneKey, updates);
      if (scan !== RCODE.NOERROR) return scan;
      this.applyUpdates(zoneKey, updates);
      return RCODE.NOERROR;
    });
  }

  /**
   * RFC 2136 section 3.2: process the Prerequisite section. The five forms
   * (section 2.4) are told apart by CLASS, TYPE and whether there is RDATA:
   *
   *   CLASS ANY,  TYPE ANY,   no RDATA   name is in use            else NXDOMAIN
   *   CLASS ANY,  TYPE t,     no RDATA   RRset exists              else NXRRSET
   *   CLASS NONE, TYPE ANY,   no RDATA   name is not in use        else YXDOMAIN
   *   CLASS NONE, TYPE t,     no RDATA   RRset does not exist      else YXRRSET
   *   zone CLASS, TYPE t,     RDATA      RRset exists with exactly
   *                                      these values              else NXRRSET
   */
  private checkPrerequisites(zoneKey: string, prereqs: UpdateRr[]): number {
    // Records of the fifth form are collected and compared per RRset at the end.
    const expected = new Map<string, { key: string; type: number; rdatas: Uint8Array[] }>();

    for (const rr of prereqs) {
      if (rr.ttl !== 0) return RCODE.FORMERR;
      if (!inZone(rr.key, zoneKey)) return RCODE.NOTZONE;
      if (rr.cls === CLASS.ANY) {
        if (rr.rdata.length !== 0) return RCODE.FORMERR;
        if (rr.type === TYPE.ANY) {
          if (!this.nameInUse(rr.key)) return RCODE.NXDOMAIN;
        } else if (!this.rrsetExists(rr.key, rr.type)) {
          return RCODE.NXRRSET;
        }
      } else if (rr.cls === CLASS.NONE) {
        if (rr.rdata.length !== 0) return RCODE.FORMERR;
        if (rr.type === TYPE.ANY) {
          if (this.nameInUse(rr.key)) return RCODE.YXDOMAIN;
        } else if (this.rrsetExists(rr.key, rr.type)) {
          return RCODE.YXRRSET;
        }
      } else if (rr.cls === CLASS.IN) {
        if (isMetaType(rr.type)) return RCODE.FORMERR;
        const id = `${rr.key} ${rr.type}`;
        const set = expected.get(id) ?? { key: rr.key, type: rr.type, rdatas: [] };
        if (!set.rdatas.some((r) => sameBytes(r, rr.rdata))) set.rdatas.push(rr.rdata);
        expected.set(id, set);
      } else {
        return RCODE.FORMERR;
      }
    }

    // Section 3.2.3: each collected RRset must match the zone's RRset of that
    // name and type exactly: same members, no more and no fewer. TTLs are not
    // compared, and order does not matter.
    for (const set of expected.values()) {
      const stored = this.rrset(set.key, set.type).map((r) => new Uint8Array(r.rdata));
      if (stored.length !== set.rdatas.length) return RCODE.NXRRSET;
      for (const want of set.rdatas) {
        if (!stored.some((have) => sameBytes(have, want))) return RCODE.NXRRSET;
      }
    }
    return RCODE.NOERROR;
  }

  /**
   * RFC 2136 section 3.4.1: check every update RR before changing anything.
   * The four forms (section 2.5) are again told apart by CLASS:
   *
   *   zone CLASS  add to an RRset           any data type
   *   CLASS ANY   delete an RRset (TYPE t) or all RRsets of a name (TYPE ANY);
   *               TTL and RDLENGTH must be zero
   *   CLASS NONE  delete one RR from an RRset; TTL must be zero
   */
  private prescan(zoneKey: string, updates: UpdateRr[]): number {
    for (const rr of updates) {
      if (!inZone(rr.key, zoneKey)) return RCODE.NOTZONE;
      if (rr.cls === CLASS.IN) {
        if (isMetaType(rr.type)) return RCODE.FORMERR;
      } else if (rr.cls === CLASS.ANY) {
        if (rr.ttl !== 0 || rr.rdata.length !== 0) return RCODE.FORMERR;
        if (isMetaType(rr.type) && rr.type !== TYPE.ANY) return RCODE.FORMERR;
      } else if (rr.cls === CLASS.NONE) {
        if (rr.ttl !== 0 || isMetaType(rr.type)) return RCODE.FORMERR;
      } else {
        return RCODE.FORMERR;
      }
    }
    return RCODE.NOERROR;
  }

  /**
   * RFC 2136 section 3.4.2: apply the update RRs in order, then bump the SOA
   * serial if anything changed (sections 3.6 and 3.7).
   */
  private applyUpdates(zoneKey: string, updates: UpdateRr[]): void {
    let changed = false;
    let soaReplaced = false;

    for (const rr of updates) {
      const apex = rr.key === zoneKey;
      const { key, type } = rr;

      if (rr.cls === CLASS.IN) {
        // 3.4.2.2: add to an RRset.
        if (type === TYPE.CNAME) {
          // A CNAME cannot join a name that owns other data; ignore it.
          if (this.sql.exec("SELECT 1 FROM rr WHERE name = ? AND type <> ? LIMIT 1", key, TYPE.CNAME).toArray().length) {
            continue;
          }
        } else if (this.rrsetExists(key, TYPE.CNAME)) {
          // And other data cannot join a name that owns a CNAME.
          continue;
        }

        if (type === TYPE.SOA) {
          // An SOA is only accepted at the apex and only if it moves the
          // serial forward; then it replaces the existing one.
          if (!apex || !serialGreater(soaSerial(rr.rdata), soaSerial(this.soa(zoneKey).rdata))) continue;
          this.write("DELETE FROM rr WHERE name = ? AND type = ?", key, type);
          this.insert(key, type, rr.ttl, rr.rdata);
          changed = soaReplaced = true;
          continue;
        }

        if (type === TYPE.CNAME) {
          // A name has at most one CNAME: adding one replaces the old one.
          const old = this.rrset(key, type);
          const first = old[0];
          if (old.length === 1 && first && first.ttl === rr.ttl && sameBytes(new Uint8Array(first.rdata), rr.rdata)) {
            continue;
          }
          this.write("DELETE FROM rr WHERE name = ? AND type = ?", key, type);
          this.insert(key, type, rr.ttl, rr.rdata);
          changed = true;
          continue;
        }

        // Ordinary types. The whole RRset takes the TTL of the newest record
        // (an RRset has one TTL, RFC 2181 section 5.2), and a record that is
        // already present is not added twice ("duplicate RRs are silently
        // ignored" apart from that TTL change).
        if (this.write("UPDATE rr SET ttl = ?1 WHERE name = ?2 AND type = ?3 AND ttl <> ?1", rr.ttl, key, type)) {
          changed = true;
        }
        const present =
          this.sql
            .exec("SELECT 1 FROM rr WHERE name = ? AND type = ? AND rdata = ? LIMIT 1", key, type, blob(rr.rdata))
            .toArray().length > 0;
        if (!present) {
          this.insert(key, type, rr.ttl, rr.rdata);
          changed = true;
        }
      } else if (rr.cls === CLASS.ANY) {
        if (type === TYPE.ANY) {
          // 3.4.2.3, TYPE ANY: delete all RRsets from a name. At the apex the
          // SOA and NS RRsets survive.
          const done = apex
            ? this.write("DELETE FROM rr WHERE name = ? AND type NOT IN (?, ?)", key, TYPE.SOA, TYPE.NS)
            : this.write("DELETE FROM rr WHERE name = ?", key);
          if (done) changed = true;
        } else {
          // 3.4.2.3: delete an RRset. The apex SOA and NS cannot be deleted.
          if (apex && (type === TYPE.SOA || type === TYPE.NS)) continue;
          if (this.write("DELETE FROM rr WHERE name = ? AND type = ?", key, type)) changed = true;
        }
      } else if (rr.cls === CLASS.NONE) {
        // 3.4.2.4: delete one RR from an RRset, matched by RDATA. The SOA
        // cannot be deleted, and neither can the last NS of the apex.
        if (apex && type === TYPE.SOA) continue;
        if (apex && type === TYPE.NS && this.rrset(key, type).length <= 1) continue;
        if (this.write("DELETE FROM rr WHERE name = ? AND type = ? AND rdata = ?", key, type, blob(rr.rdata))) {
          changed = true;
        }
      }
    }

    // Section 3.6: if the zone changed and the update did not install a new
    // SOA itself, increment the serial (wrapping per RFC 1982, never to 0).
    if (changed && !soaReplaced) {
      const soa = this.soa(zoneKey);
      const serial = (soaSerial(soa.rdata) + 1) >>> 0 || 1;
      const at = soa.rdata.length - 20;
      new DataView(soa.rdata.buffer, soa.rdata.byteOffset).setUint32(at, serial);
      this.write("UPDATE rr SET rdata = ? WHERE name = ? AND type = ?", blob(soa.rdata), zoneKey, TYPE.SOA);
    }
  }
}
