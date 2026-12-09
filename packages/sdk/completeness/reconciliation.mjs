// Reconciliation reports (docs/architecture/specs/08-completeness-sequence-reconciliation.md
// §3, approved 2026-11-28).
//
// - verifyReconciliationReport: the signed intentrax.reconciliation_report/0.1
//   envelope. Order: envelope structure, signature integrity, payload rules
//   (§3.2–§3.4, including the §3.4 result rule), then signer trust: the key
//   must be pinned with purpose EFFECT_VERIFIER (spec 00 §5).
// - checkReconciliation: §3.5, the report against CONTIGUOUS sequence
//   reports over the range exports, and, when the inventory disclosure is
//   supplied, the inventory hash and a re-run of the match.
// - checkReconciliations: several reports at once; verified reports for one
//   system whose periods overlap all fail.
//
// Statuses: VERIFIED, INSUFFICIENT_EVIDENCE (unpinned or compromised
// signer, a stream range without its export) and FAILED. A report that is
// not VERIFIED never changes a record's completeness limitation.
//
// Port-parity with the Go verifier (offlineproof/completeness.go), pinned by
// docs/architecture/specs/vectors/08-completeness-cases.json.

import { CODE, DOMAIN_FACT_COMMITMENT, PURPOSE, REVOCATION_KEY_COMPROMISE, digest, parseEnvelope, parseTime, validHash, verifyEnvelope } from "../envelope/index.mjs";

import { SEQUENCE_RESULT, checkSequence, validStreamId } from "./sequence.mjs";

export const RECONCILIATION_PAYLOAD_TYPE = "intentrax.reconciliation_report/0.1";
export const RECONCILIATION_CHECK_SCHEMA_VERSION = "intentrax.completeness.reconciliation_check/0.1";
export const INVENTORY_DISCLOSURE_SCHEMA_VERSION = "intentrax.reconciliation_inventory/0.1";
export const DOMAIN_RECONCILIATION_INVENTORY = "INTENTRAX_RECONCILIATION_INVENTORY_V0_1";
export const MATCHING_RULE_CORRELATION_KEY = "CORRELATION_KEY_V0_1";
// The fact-commitment field of an inventory item (spec 00 §7).
export const INVENTORY_ITEM_FIELD = "inventory_item";

export const RECONCILIATION_RESULT = Object.freeze({ COMPLETE: "COMPLETE", GAPS_FLAGGED: "GAPS_FLAGGED", INVENTORY_INCOMPLETE: "INVENTORY_INCOMPLETE" });
export const CHECK_STATUS = Object.freeze({ VERIFIED: "VERIFIED", INSUFFICIENT_EVIDENCE: "INSUFFICIENT_EVIDENCE", FAILED: "FAILED" });
export const REMATCH_STATUS = Object.freeze({ MATCH: "MATCH", MISMATCH: "MISMATCH", NOT_RECHECKED: "NOT_RECHECKED" });

export const RECONCILIATION_CODE = Object.freeze({
  MALFORMED: "RECONCILIATION_REPORT_MALFORMED",
  TIME_INVALID: "RECONCILIATION_TIME_INVALID",
  COUNTS_INCONSISTENT: "RECONCILIATION_COUNTS_INCONSISTENT",
  RESULT_INCONSISTENT: "RECONCILIATION_RESULT_INCONSISTENT",
  SIGNER_KEY_REVOKED_COMPROMISED: "SIGNER_KEY_REVOKED_COMPROMISED",
  RANGE_NOT_SUPPLIED: "RECONCILIATION_RANGE_NOT_SUPPLIED",
  RANGE_NOT_CONTIGUOUS: "RECONCILIATION_RANGE_NOT_CONTIGUOUS",
  RANGE_MISMATCH: "RECONCILIATION_RANGE_MISMATCH",
  REMATCH_MISMATCH: "RECONCILIATION_REMATCH_MISMATCH",
  PERIODS_OVERLAP: "RECONCILIATION_PERIODS_OVERLAP",
});
const C = RECONCILIATION_CODE;

const REPORT_ID = /^rec_[0-9A-HJKMNP-TV-Z]{26}$/;
const SOURCE_AUTHENTICATION = new Set(["SIGNED_RECEIPT", "CHANNEL_AUTHENTICATED", "NONE"]);
const UNMATCHED_FLAGS = new Set(["ADMITTED_NOT_OBSERVED", "DENIED_BUT_OBSERVED"]);
const PAYLOAD_MEMBERS = ["attested_at", "in_scope_principal_refs", "inventory", "limitations", "matched_count", "matching_rule", "out_of_scope_count", "period", "records", "report_id", "result", "schema_version", "system", "tenant_id", "unmatched_records", "unrecorded_actions"];
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const nonEmpty = (v) => typeof v === "string" && v !== "";
const count = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const positive = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
const exact = (o, names, optional = []) => isObject(o) && names.every((k) => own(o, k)) && Object.keys(o).every((k) => names.includes(k) || optional.includes(k));
const sortedUnique = (values) => [...new Set(values)].sort();
const unique = (values) => new Set(values).size === values.length;
const NO_KEYS = Object.freeze({ resolveKey: () => undefined });

function time(s) {
  try {
    return parseTime(s);
  } catch {
    return undefined;
  }
}

// inventoryHash is §3.3: D(INTENTRAX_RECONCILIATION_INVENTORY_V0_1,
// {"items": [<item_ref_commitment>, …]}) over the sorted commitments.
export function inventoryHash(itemRefCommitments) {
  return digest(DOMAIN_RECONCILIATION_INVENTORY, { items: [...itemRefCommitments].sort() });
}

// expectedReconciliationResult is §3.4: COMPLETE only for an authenticated,
// fully paginated inventory whose retention covers the period, with nothing
// flagged.
export function expectedReconciliationResult(p) {
  const inv = p.inventory;
  if (!inv.pagination_exhausted || !inv.retention_covers_period || inv.source_authentication === "NONE") return RECONCILIATION_RESULT.INVENTORY_INCOMPLETE;
  return p.unrecorded_actions.length === 0 && p.unmatched_records.length === 0 ? RECONCILIATION_RESULT.COMPLETE : RECONCILIATION_RESULT.GAPS_FLAGGED;
}

// reconciliationPayloadInvalidFields validates the payload members (§3.2,
// §3.3). It returns sorted top-level member names; ["members"] when members
// are missing or unknown.
export function reconciliationPayloadInvalidFields(p) {
  if (!exact(p, PAYLOAD_MEMBERS)) return ["members"];
  const f = [];
  if (!REPORT_ID.test(typeof p.report_id === "string" ? p.report_id : "")) f.push("report_id");
  const tenantOk = nonEmpty(p.tenant_id);
  if (!tenantOk) f.push("tenant_id");
  const s = p.system;
  if (!exact(s, ["connector_id", "connector_version", "inventory_definition_hash", "target_system"]) || !nonEmpty(s.connector_id) || !nonEmpty(s.connector_version) || !validHash(s.inventory_definition_hash) || !nonEmpty(s.target_system)) f.push("system");
  const per = p.period;
  if (!exact(per, ["end", "start"]) || time(per.start) === undefined || time(per.end) === undefined || !(time(per.end) > time(per.start))) f.push("period");
  const refs = p.in_scope_principal_refs;
  if (!Array.isArray(refs) || refs.length === 0 || !refs.every(validHash) || !unique(refs)) f.push("in_scope_principal_refs");
  const inv = p.inventory;
  if (!exact(inv, ["credential_declaration_hash", "inventory_hash", "item_count", "pagination_exhausted", "retention_covers_period", "retrieved_at", "source_authentication", "source_operation"])
    || !validHash(inv.credential_declaration_hash) || !validHash(inv.inventory_hash) || !count(inv.item_count)
    || typeof inv.pagination_exhausted !== "boolean" || typeof inv.retention_covers_period !== "boolean"
    || time(inv.retrieved_at) === undefined || !SOURCE_AUTHENTICATION.has(inv.source_authentication) || !nonEmpty(inv.source_operation)) f.push("inventory");
  const rec = p.records;
  let streamsOk = false;
  if (exact(rec, ["in_scope_count", "streams"]) && count(rec.in_scope_count) && Array.isArray(rec.streams) && rec.streams.length > 0) {
    streamsOk = rec.streams.every((st) => exact(st, ["first_sequence", "last_aep_hash", "last_sequence", "stream_id"]) && positive(st.first_sequence) && positive(st.last_sequence)
      && st.first_sequence <= st.last_sequence && validHash(st.last_aep_hash) && tenantOk && validStreamId(st.stream_id, p.tenant_id))
      && unique(rec.streams.map((st) => st.stream_id));
  }
  if (!streamsOk) f.push("records");
  if (p.matching_rule !== MATCHING_RULE_CORRELATION_KEY) f.push("matching_rule");
  if (!count(p.matched_count)) f.push("matched_count");
  const un = p.unrecorded_actions;
  if (!Array.isArray(un) || !un.every((a) => exact(a, ["flag", "item_ref_commitment", "occurred_at", "operation"]) && a.flag === "NO_RECORD" && validHash(a.item_ref_commitment) && time(a.occurred_at) !== undefined && nonEmpty(a.operation))
    || !unique(un.map((a) => a.item_ref_commitment))) f.push("unrecorded_actions");
  const um = p.unmatched_records;
  const inRange = (n) => streamsOk && rec.streams.some((st) => n >= st.first_sequence && n <= st.last_sequence);
  if (!Array.isArray(um) || !um.every((r) => exact(r, ["aep_hash", "flag", "sequence_number"]) && validHash(r.aep_hash) && UNMATCHED_FLAGS.has(r.flag) && positive(r.sequence_number) && inRange(r.sequence_number))
    || !unique(um.map((r) => r.aep_hash))) f.push("unmatched_records");
  if (!count(p.out_of_scope_count)) f.push("out_of_scope_count");
  if (!Object.values(RECONCILIATION_RESULT).includes(p.result)) f.push("result");
  if (time(p.attested_at) === undefined) f.push("attested_at");
  if (!Array.isArray(p.limitations) || !p.limitations.every(nonEmpty) || !unique(p.limitations)) f.push("limitations");
  return sortedUnique(f);
}

// reconciliationPayloadCode applies the cross-member rules to a payload
// whose members are valid. Returns "" or a FAILED code.
function reconciliationPayloadCode(p) {
  const start = time(p.period.start);
  const end = time(p.period.end);
  const retrieved = time(p.inventory.retrieved_at);
  // An inventory pulled before the period ended cannot hold all of it; the
  // report cannot be attested before its inventory was pulled.
  if (p.unrecorded_actions.some((a) => time(a.occurred_at) < start || time(a.occurred_at) >= end) || retrieved < end || time(p.attested_at) < retrieved) return C.TIME_INVALID;
  if (p.matched_count + p.unrecorded_actions.length + p.out_of_scope_count > p.inventory.item_count
    || p.matched_count > p.records.in_scope_count || p.unmatched_records.length > p.records.in_scope_count) return C.COUNTS_INCONSISTENT;
  if (p.result !== expectedReconciliationResult(p)) return C.RESULT_INCONSISTENT;
  // A COMPLETE report (its result already checked) flags nothing, so its
  // matched and out-of-scope items must account for the whole inventory
  // (Codex on #634).
  if (p.result === RECONCILIATION_RESULT.COMPLETE && p.matched_count + p.out_of_scope_count !== p.inventory.item_count) return C.COUNTS_INCONSISTENT;
  return "";
}

// verifyReconciliationReport checks one signed report against EFFECT_VERIFIER
// keys (a resolver from envelope.pinnedKeys or preapproval envelopeKeys; null
// for none). Returns {status, code, invalid_fields, envelope_hash, payload}.
// payload is set only when status is VERIFIED.
export function verifyReconciliationReport(raw, keys) {
  const out = (status, code, extra = {}) => ({ status, code, invalid_fields: [], envelope_hash: "", payload: null, ...extra });
  let env;
  try {
    env = parseEnvelope(raw);
  } catch (err) {
    return out(CHECK_STATUS.FAILED, err?.code ?? CODE.MALFORMED);
  }
  let res;
  try {
    res = verifyEnvelope(raw, { payloadType: RECONCILIATION_PAYLOAD_TYPE, purpose: PURPOSE.EFFECT_VERIFIER, signingTimeField: "attested_at" }, keys ?? NO_KEYS);
  } catch (err) {
    return out(CHECK_STATUS.FAILED, err?.code ?? CODE.MALFORMED, { envelope_hash: env.envelopeHash });
  }
  const base = { envelope_hash: env.envelopeHash };
  if (!res.integrityOk) return out(CHECK_STATUS.FAILED, CODE.SIGNATURE_INVALID, base);
  const p = env.payload;
  const invalid = reconciliationPayloadInvalidFields(p);
  if (invalid.length > 0) return out(CHECK_STATUS.FAILED, C.MALFORMED, { ...base, invalid_fields: invalid });
  const code = reconciliationPayloadCode(p);
  if (code !== "") return out(CHECK_STATUS.FAILED, code, base);
  if (res.trusted) return out(CHECK_STATUS.VERIFIED, "", { ...base, payload: p });
  if (res.code === CODE.SIGNER_NOT_PINNED) return out(CHECK_STATUS.INSUFFICIENT_EVIDENCE, res.code, base);
  if (res.code === CODE.SIGNER_KEY_REVOKED) {
    const pinned = (keys ?? NO_KEYS).resolveKey(env.signature.keyId, env.signature.keyVersion);
    if (pinned?.revocationReason === REVOCATION_KEY_COMPROMISE) return out(CHECK_STATUS.INSUFFICIENT_EVIDENCE, C.SIGNER_KEY_REVOKED_COMPROMISED, base);
  }
  return out(CHECK_STATUS.FAILED, res.code, base);
}

// reconciliationPeriodsOverlap returns the [report_id, report_id] pairs of
// verified payloads for one system (tenant, connector_id, target_system)
// whose half-open periods overlap (§3.2: they must not).
export function reconciliationPeriodsOverlap(payloads) {
  const pairs = [];
  for (let i = 0; i < payloads.length; i++) {
    for (let j = i + 1; j < payloads.length; j++) {
      const a = payloads[i];
      const b = payloads[j];
      if (a.tenant_id !== b.tenant_id || a.system.connector_id !== b.system.connector_id || a.system.target_system !== b.system.target_system) continue;
      if (time(a.period.start) < time(b.period.end) && time(b.period.start) < time(a.period.end)) pairs.push([a.report_id, b.report_id].sort());
    }
  }
  return pairs.sort((x, y) => (x[0] + "\u0000" + x[1] < y[0] + "\u0000" + y[1] ? -1 : 1));
}

function exportStream(records, report) {
  if (report.result !== SEQUENCE_RESULT.VERIFICATION_FAILED) return report.stream_id;
  const r = (Array.isArray(records) ? records : []).find((x) => isObject(x?.record_sequence) && typeof x.record_sequence.stream_id === "string");
  return r === undefined ? "" : r.record_sequence.stream_id;
}

// inventoryItemCommitment is item_ref_commitment: a spec 00 §7 fact
// commitment over the item's matching fields,
//   D("INTENTRAX_FACT_COMMITMENT_V0_1", {field: "inventory_item", salt,
//     value: {correlation_key_hash?, occurred_at, operation, principal_ref}})
// (JCS-INT; correlation_key_hash omitted when the item has none). The signed
// report's inventory_hash covers the commitments, so the disclosed fields
// are bound to the report through them.
export function inventoryItemCommitment(item) {
  const value = { occurred_at: item.occurred_at, operation: item.operation, principal_ref: item.principal_ref };
  if (own(item, "correlation_key_hash")) value.correlation_key_hash = item.correlation_key_hash;
  return digest(DOMAIN_FACT_COMMITMENT, { field: INVENTORY_ITEM_FIELD, salt: item.salt, value });
}

// parseInventoryDisclosure decodes intentrax.reconciliation_inventory/0.1:
// {schema_version, report_id, items: [{correlation_key_hash?,
// item_ref_commitment, occurred_at, operation, principal_ref, salt}]}.
// Returns the value or null when malformed.
export function parseInventoryDisclosure(value) {
  if (!exact(value, ["items", "report_id", "schema_version"]) || value.schema_version !== INVENTORY_DISCLOSURE_SCHEMA_VERSION || !nonEmpty(value.report_id) || !Array.isArray(value.items)) return null;
  const ok = value.items.every((it) => exact(it, ["item_ref_commitment", "occurred_at", "operation", "principal_ref", "salt"], ["correlation_key_hash"]) && validHash(it.item_ref_commitment)
    && time(it.occurred_at) !== undefined && nonEmpty(it.operation) && validHash(it.principal_ref) && (!own(it, "correlation_key_hash") || validHash(it.correlation_key_hash))
    && typeof it.salt === "string" && /^[0-9a-f]{64}$/.test(it.salt));
  if (!ok || !unique(value.items.map((it) => it.item_ref_commitment))) return null;
  return value;
}

// rematch re-runs CORRELATION_KEY_V0_1 over the disclosed inventory and the
// records of the verified range (§3.5 step 3). It returns {reasons, unchecked}:
// sorted mismatch reasons ([] when nothing disagrees), and why the admitted
// records could not all be accounted for ("" when they were). The
// connector's operation-to-tool mapping is not in the report, so only the
// correlation key is re-checked.
//
// Which records belong to the reconciled system is the relying party's
// mapping (systems: {server_id: connector_id}); the stream holds every
// system's records. With it, every ADMITTED record of the system decided in
// the period that no in-scope item observed must be flagged
// ADMITTED_NOT_OBSERVED, and in_scope_count must equal the system's
// records. Without it, or when a record in the period names no server
// (COMMITTED disclosure), the re-match is never a MATCH. With the mapping,
// only the system's records are match candidates, so an item cannot be
// matched to another system's record.
//
// Each item's fields must open its item_ref_commitment first; an item that
// does not (INVENTORY_ITEM_COMMITMENT_MISMATCH) ends the re-match, because
// its fields are not the ones the report committed to.
function rematch(p, inventory, records, systems) {
  const reasons = [];
  if (inventory.report_id !== p.report_id) return { reasons: ["INVENTORY_REPORT_ID_MISMATCH"], unchecked: "" };
  const unbound = inventory.items.filter((it) => inventoryItemCommitment(it) !== it.item_ref_commitment).map((it) => `INVENTORY_ITEM_COMMITMENT_MISMATCH:${it.item_ref_commitment}`);
  if (unbound.length > 0) return { reasons: sortedUnique(unbound), unchecked: "" };
  const mapped = isObject(systems) && Object.keys(systems).length > 0;
  const ofSystem = (r) => nonEmpty(r?.admission?.server_id) && Object.hasOwn(systems, r.admission.server_id) && systems[r.admission.server_id] === p.system.connector_id;
  if (inventoryHash(inventory.items.map((it) => it.item_ref_commitment)) !== p.inventory.inventory_hash) reasons.push("INVENTORY_HASH_MISMATCH");
  if (inventory.items.length !== p.inventory.item_count) reasons.push("ITEM_COUNT_MISMATCH");
  const start = time(p.period.start);
  const end = time(p.period.end);
  const inPeriod = (t) => time(t) >= start && time(t) < end;
  if (inventory.items.some((it) => !inPeriod(it.occurred_at))) reasons.push("ITEM_OUTSIDE_PERIOD");
  const scope = new Set(p.in_scope_principal_refs);
  const inScope = inventory.items.filter((it) => scope.has(it.principal_ref));
  if (inventory.items.length - inScope.length !== p.out_of_scope_count) reasons.push("OUT_OF_SCOPE_COUNT_MISMATCH");
  const byKey = new Map();
  for (const r of records) {
    const key = r?.admission?.idempotency_key_hash;
    if (!nonEmpty(key) || (mapped && !ofSystem(r))) continue;
    if (!byKey.has(key)) byKey.set(key, []);
    byKey.get(key).push(r);
  }
  const flagged = new Map(p.unrecorded_actions.map((a) => [a.item_ref_commitment, a]));
  const unmatched = new Map(p.unmatched_records.map((u) => [u.aep_hash, u]));
  const observed = new Set();
  let matched = 0;
  for (const it of inScope) {
    const candidates = own(it, "correlation_key_hash") ? byKey.get(it.correlation_key_hash) ?? [] : [];
    const flag = flagged.get(it.item_ref_commitment);
    if (candidates.length === 0) {
      if (flag === undefined) reasons.push(`UNRECORDED_ACTION_NOT_FLAGGED:${it.item_ref_commitment}`);
      else if (flag.occurred_at !== it.occurred_at || flag.operation !== it.operation) reasons.push(`UNRECORDED_ACTION_MISMATCH:${it.item_ref_commitment}`);
      continue;
    }
    if (flag !== undefined) reasons.push(`FLAGGED_ACTION_HAS_RECORD:${it.item_ref_commitment}`);
    if (candidates.some((r) => r.admission.admission_status === "ADMITTED")) matched += 1;
    for (const r of candidates) {
      observed.add(r.aep_hash);
      if (r.admission.admission_status === "DENIED" && unmatched.get(r.aep_hash)?.flag !== "DENIED_BUT_OBSERVED") reasons.push(`DENIED_RECORD_NOT_FLAGGED:${r.aep_hash}`);
    }
  }
  const inScopeRefs = new Set(inScope.map((it) => it.item_ref_commitment));
  for (const a of p.unrecorded_actions) if (!inScopeRefs.has(a.item_ref_commitment)) reasons.push(`FLAGGED_ACTION_NOT_IN_INVENTORY:${a.item_ref_commitment}`);
  if (matched !== p.matched_count) reasons.push("MATCHED_COUNT_MISMATCH");
  for (const u of p.unmatched_records) {
    const r = records.find((x) => x.aep_hash === u.aep_hash && x.record_sequence?.sequence_number === u.sequence_number);
    if (r === undefined) {
      reasons.push(`UNMATCHED_RECORD_NOT_IN_RANGE:${u.aep_hash}`);
      continue;
    }
    const status = r.admission?.admission_status;
    const consistent = u.flag === "ADMITTED_NOT_OBSERVED" ? status === "ADMITTED" && !observed.has(r.aep_hash) : status === "DENIED" && observed.has(r.aep_hash);
    if (!consistent) reasons.push(`UNMATCHED_RECORD_INCONSISTENT:${u.aep_hash}`);
    else if (!inPeriod(r.admission.decided_at)) reasons.push(`UNMATCHED_RECORD_OUTSIDE_PERIOD:${u.aep_hash}`);
  }
  let unchecked = "";
  if (!mapped) {
    unchecked = "SYSTEM_MAPPING_NOT_SUPPLIED";
  } else {
    let unknown = false;
    let systemRecords = 0;
    const seen = new Set();
    for (const r of records) {
      if (!isObject(r?.admission) || seen.has(r.aep_hash) || time(r.admission.decided_at) === undefined || !inPeriod(r.admission.decided_at)) continue;
      seen.add(r.aep_hash);
      const server = r.admission.server_id;
      if (!nonEmpty(server)) {
        unknown = true;
        continue;
      }
      if (!ofSystem(r)) continue;
      systemRecords += 1;
      if (r.admission.admission_status === "ADMITTED" && !observed.has(r.aep_hash) && unmatched.get(r.aep_hash)?.flag !== "ADMITTED_NOT_OBSERVED") {
        reasons.push(`ADMITTED_RECORD_NOT_FLAGGED:${r.aep_hash}`);
      }
    }
    if (unknown) unchecked = "RECORD_SYSTEM_UNKNOWN";
    else if (systemRecords !== p.records.in_scope_count) reasons.push("IN_SCOPE_COUNT_MISMATCH");
  }
  return { reasons: sortedUnique(reasons), unchecked };
}

// checkReconciliation is §3.5 for one report:
//   input.report     the signed envelope (raw JSON or a value)
//   input.exports    range exports, each an array of sequence records
//                    ({aep_hash, tenant_id, trusted, record_sequence,
//                    admission: {admission_status, decided_at,
//                    idempotency_key_hash, server_id?} | null})
//   input.inventory  the inventory disclosure, or null
//   input.systems    {server_id: connector_id}, the relying party's mapping of
//                    MCP servers to connectors; needed for a MATCH
// keys: EFFECT_VERIFIER key resolver.
export function checkReconciliation({ report, exports = [], inventory = null, systems = null } = {}, keys = null) {
  const raw = typeof report === "string" || report instanceof Uint8Array ? report : JSON.stringify(report);
  const verified = verifyReconciliationReport(raw, keys);
  const check = {
    schema_version: RECONCILIATION_CHECK_SCHEMA_VERSION,
    status: verified.status,
    code: verified.code,
    invalid_fields: verified.invalid_fields,
    envelope_hash: verified.envelope_hash,
    sequence: [],
    rematch: { status: REMATCH_STATUS.NOT_RECHECKED, reasons: ["REPORT_NOT_VERIFIED"] },
  };
  if (verified.status !== CHECK_STATUS.VERIFIED) return check;
  const p = verified.payload;
  Object.assign(check, { report_id: p.report_id, tenant_id: p.tenant_id, system: p.system, period: p.period, result: p.result, payload: p });

  const checked = exports.map((records) => {
    const sequenceReport = checkSequence(records);
    return { records, report: sequenceReport, stream: exportStream(records, sequenceReport) };
  });
  let failed = "";
  let insufficient = "";
  const rangeRecords = [];
  for (const st of [...p.records.streams].sort((a, b) => (a.stream_id < b.stream_id ? -1 : 1))) {
    const candidates = checked.filter((c) => c.stream === st.stream_id);
    if (candidates.length === 0) {
      check.sequence.push({ stream_id: st.stream_id, result: "NOT_SUPPLIED", range_match: false });
      if (insufficient === "") insufficient = C.RANGE_NOT_SUPPLIED;
      continue;
    }
    const broken = candidates.find((c) => c.report.result !== SEQUENCE_RESULT.CONTIGUOUS);
    if (broken !== undefined) {
      check.sequence.push({ stream_id: st.stream_id, result: broken.report.result, range_match: false });
      if (failed === "") failed = C.RANGE_NOT_CONTIGUOUS;
      continue;
    }
    const match = candidates.find((c) => c.report.first_sequence === st.first_sequence && c.report.last_sequence === st.last_sequence && c.report.last_aep_hash === st.last_aep_hash);
    check.sequence.push({ stream_id: st.stream_id, result: SEQUENCE_RESULT.CONTIGUOUS, range_match: match !== undefined });
    if (match === undefined) {
      if (failed === "") failed = C.RANGE_MISMATCH;
      continue;
    }
    rangeRecords.push(...match.records);
  }
  if (failed !== "" || insufficient !== "") {
    check.status = failed !== "" ? CHECK_STATUS.FAILED : CHECK_STATUS.INSUFFICIENT_EVIDENCE;
    check.code = failed !== "" ? failed : insufficient;
    check.rematch = { status: REMATCH_STATUS.NOT_RECHECKED, reasons: ["RANGE_NOT_VERIFIED"] };
    return check;
  }
  if (inventory === null || inventory === undefined) {
    check.rematch = { status: REMATCH_STATUS.NOT_RECHECKED, reasons: ["INVENTORY_NOT_DISCLOSED"] };
    return check;
  }
  const disclosed = parseInventoryDisclosure(inventory);
  const { reasons, unchecked } = disclosed === null ? { reasons: ["INVENTORY_MALFORMED"], unchecked: "" } : rematch(p, disclosed, rangeRecords, systems);
  if (reasons.length > 0) {
    check.status = CHECK_STATUS.FAILED;
    check.code = C.REMATCH_MISMATCH;
    check.rematch = { status: REMATCH_STATUS.MISMATCH, reasons };
    return check;
  }
  if (unchecked !== "") {
    check.rematch = { status: REMATCH_STATUS.NOT_RECHECKED, reasons: [unchecked] };
    return check;
  }
  check.rematch = { status: REMATCH_STATUS.MATCH, reasons: ["OPERATION_TOOL_MATCH_NOT_RECHECKED"] };
  return check;
}

// checkReconciliations checks several reports; verified reports for one
// system with overlapping periods all become FAILED
// (RECONCILIATION_PERIODS_OVERLAP).
export function checkReconciliations(inputs, keys = null) {
  const checks = inputs.map((input) => checkReconciliation(input, keys));
  const verified = checks.filter((c) => c.status === CHECK_STATUS.VERIFIED);
  const overlapping = new Set(reconciliationPeriodsOverlap(verified.map((c) => c.payload)).flat());
  for (const c of verified) {
    if (overlapping.has(c.report_id)) {
      c.status = CHECK_STATUS.FAILED;
      c.code = C.PERIODS_OVERLAP;
    }
  }
  return checks;
}
