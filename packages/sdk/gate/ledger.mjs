// The consumed-approval ledger of a local gate (spec 02 §4.1 condition 6,
// read locally).
//
// An `intentrax.approval/0.1` envelope is single use. The hosted engine keeps
// a per-tenant ledger; a local gate (the `intentrax guard` hook, the
// `intentrax mcp proxy`) keeps this file instead. Each line records one
// approval the gate counted, hash-chained to the line before it:
//
//   {"schema":"intentrax.gate.consumed_approval/v0.1","seq":1,"prev_hash":"000…",
//    "consumed_at":"…","gate":"guard","approval_id":"apr_…","envelope_hash":"…",
//    "admission_request_hash":"…","arguments_hash":"…","constraint_id":"…",
//    "entry_hash":"…"}
//
// entry_hash = D("INTENTRAX_GATE_CONSUMED_APPROVAL_V0_1", every other member).
// A head file (`<ledger>.head.json`) names the last seq and entry_hash, so a
// removed tail is caught.
//
// Single use is per gate: when the guard hook and the MCP proxy both sit in
// front of one MCP tool, each counts the approval once for the call it gates.
// A second identical call is refused by both.
//
// LOCAL AND NOT TRUST-BEARING, like the guard's records: anyone who can write
// this folder can rewrite the file. The guard blocks the agent from changing
// it. A ledger that does not verify fails closed: no approval is counted.

import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { basename, dirname, join } from "node:path";

import { PROFILE_INT, digest } from "../envelope/index.mjs";
import { withLock } from "../guard/records.mjs";

export const LEDGER_SCHEMA = "intentrax.gate.consumed_approval/v0.1";
export const LEDGER_HEAD_SCHEMA = "intentrax.gate.consumed_approval_head/v0.1";
export const LEDGER_DOMAIN = "INTENTRAX_GATE_CONSUMED_APPROVAL_V0_1";
export const LEDGER_GENESIS = "0".repeat(64);
export const GATES = Object.freeze(["guard", "mcp-proxy"]);

const MEMBERS = ["admission_request_hash", "approval_id", "arguments_hash", "constraint_id", "consumed_at", "entry_hash", "envelope_hash", "gate", "prev_hash", "schema", "seq"];

export class LedgerError extends Error {
  constructor(message) {
    super(message);
    this.name = "LedgerError";
    this.code = "APPROVAL_LEDGER_BROKEN";
  }
}

export const headPathOf = (ledgerPath) => join(dirname(ledgerPath), basename(ledgerPath).replace(/\.jsonl$/, "") + ".head.json");

export function entryHash(body) {
  return digest(LEDGER_DOMAIN, body, PROFILE_INT);
}

// readLedger(path) -> { entries, consumed: Set<"gate\napproval_id">, seq, head }
// Throws LedgerError when the file or its head does not verify.
export function readLedger(ledgerPath) {
  const headPath = headPathOf(ledgerPath);
  const hasFile = existsSync(ledgerPath);
  const hasHead = existsSync(headPath);
  const consumed = new Set();
  if (!hasFile) {
    if (hasHead) throw new LedgerError(`${basename(headPath)} exists but ${basename(ledgerPath)} is missing (consumed approvals were deleted)`);
    return { entries: [], consumed, seq: 0, head: LEDGER_GENESIS };
  }
  const lines = readFileSync(ledgerPath, "utf8").split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  let prev = LEDGER_GENESIS;
  const entries = [];
  lines.forEach((line, i) => {
    const n = i + 1;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      throw new LedgerError(`line ${n} is not valid JSON`);
    }
    if (e === null || typeof e !== "object" || Array.isArray(e) || Object.keys(e).sort().join(",") !== MEMBERS.join(",")) {
      throw new LedgerError(`line ${n} does not have exactly the ledger members`);
    }
    if (e.schema !== LEDGER_SCHEMA) throw new LedgerError(`line ${n} has schema ${JSON.stringify(e.schema)}`);
    if (e.seq !== n) throw new LedgerError(`line ${n} has seq ${e.seq} (an entry was inserted, deleted or reordered)`);
    if (e.prev_hash !== prev) throw new LedgerError(`line ${n}: prev_hash does not match line ${n - 1}`);
    if (!GATES.includes(e.gate) || typeof e.approval_id !== "string" || e.approval_id === "") throw new LedgerError(`line ${n} is malformed`);
    const { entry_hash: hash, ...body } = e;
    let computed;
    try {
      computed = entryHash(body);
    } catch (err) {
      throw new LedgerError(`line ${n} cannot be canonicalised: ${err.message}`);
    }
    if (computed !== hash) throw new LedgerError(`line ${n}: entry_hash does not match its content (the entry was edited)`);
    consumed.add(`${e.gate}\n${e.approval_id}`);
    entries.push(e);
    prev = hash;
  });
  if (!hasHead) {
    if (entries.length > 0) throw new LedgerError(`${basename(headPath)} is missing`);
  } else {
    let head;
    try {
      head = JSON.parse(readFileSync(headPath, "utf8"));
    } catch {
      throw new LedgerError(`${basename(headPath)} is unreadable`);
    }
    // The head may lag behind the file (a crash between the append and the
    // head write): extra entries only add consumptions, the safe direction.
    // A head past the end, or one naming another entry, means entries were
    // removed or replaced.
    const at = Number.isSafeInteger(head?.seq) && head.seq >= 0 && head.seq <= entries.length ? (head.seq === 0 ? LEDGER_GENESIS : entries[head.seq - 1].entry_hash) : null;
    if (head?.schema !== LEDGER_HEAD_SCHEMA || at === null || head.entry_hash !== at) {
      throw new LedgerError(`${basename(headPath)} names entry #${head?.seq} but the ledger ends at #${entries.length} (entries were removed or replaced)`);
    }
  }
  return { entries, consumed, seq: entries.length, head: prev };
}

export const consumedKey = (gate, approvalId) => `${gate}\n${approvalId}`;

// appendConsumed(path, state, rows, nowText) appends rows after `state` (from
// readLedger in the same lock) and rewrites the head. Returns the entries.
export function appendConsumed(ledgerPath, state, rows, consumedAt) {
  let prev = state.head;
  let seq = state.seq;
  const out = [];
  for (const row of rows) {
    seq += 1;
    const body = {
      schema: LEDGER_SCHEMA,
      seq,
      prev_hash: prev,
      consumed_at: consumedAt,
      gate: row.gate,
      approval_id: row.approval_id,
      envelope_hash: row.envelope_hash,
      admission_request_hash: row.admission_request_hash,
      arguments_hash: row.arguments_hash,
      constraint_id: row.constraint_id,
    };
    const entry = { ...body, entry_hash: entryHash(body) };
    out.push(entry);
    prev = entry.entry_hash;
  }
  if (out.length === 0) return out;
  const fd = openSync(ledgerPath, "a", 0o600);
  try {
    writeSync(fd, out.map((e) => JSON.stringify(e)).join("\n") + "\n");
  } finally {
    closeSync(fd);
  }
  writeHead(headPathOf(ledgerPath), { schema: LEDGER_HEAD_SCHEMA, seq, entry_hash: prev });
  return out;
}

function writeHead(path, head) {
  // Same-directory rename keeps the head atomic.
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, JSON.stringify(head, null, 2) + "\n");
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
}

// withLedger(path, fn) runs fn(state) under the folder's lock (the guard's
// records lock when the ledger sits in .intentrax/guard). fn may append.
export function withLedger(ledgerPath, fn) {
  mkdirSync(dirname(ledgerPath), { recursive: true });
  return withLock(dirname(ledgerPath), () => fn(readLedger(ledgerPath)));
}
