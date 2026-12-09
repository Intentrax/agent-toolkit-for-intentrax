// Completeness (docs/architecture/specs/08-completeness-sequence-reconciliation.md,
// approved 2026-11-28 with S-1…S-5): the per-tenant record sequence, signed
// reconciliation reports, and the §4 limitation change for one proof.
//
// Completeness is not an assessment dimension and no profile requires it
// (§5.4): it is reported beside the verdict, which it never changes. Absent
// or invalid evidence never upgrades: COMPLETENESS_NOT_ESTABLISHED is replaced
// only for a record inside a verified reconciliation report's system, period
// and CONTIGUOUS range.
//
// verify-proof (cli/intentrax.mjs) uses it from SDK 1.19.0: sealedRecordSequence
// fails a malformed member closed, and uncheckedCompleteness + applyCompleteness
// add the block beside the verdict. From SDK 1.21.0 the CLI's verify-sequence,
// verify-reconciliation and verify-proof --range-export /
// --reconciliation-report / --connector use the rest.

import { parseTime } from "../envelope/index.mjs";
import { sealedAdmissionBinding } from "../preapproval/admission.mjs";

import { CHECK_STATUS, RECONCILIATION_RESULT, checkReconciliations } from "./reconciliation.mjs";
import { SEQUENCE_RESULT, aepHashOf, checkSequence, sealedRecordSequence, sequenceHashesAt } from "./sequence.mjs";

export * from "./sequence.mjs";
export * from "./reconciliation.mjs";

// §4 limitation codes and texts (S-5: adopted exactly). The
// COMPLETENESS_NOT_ESTABLISHED text is the existing one, unchanged.
export const COMPLETENESS_LIMITATION = Object.freeze({
  NOT_ESTABLISHED: "COMPLETENESS_NOT_ESTABLISHED",
  SCOPED_TO_RECONCILED_SYSTEM: "COMPLETENESS_SCOPED_TO_RECONCILED_SYSTEM",
  GAPS_FLAGGED: "COMPLETENESS_GAPS_FLAGGED",
  TAIL_NOT_ANCHORED: "COMPLETENESS_TAIL_NOT_ANCHORED",
});
export const COMPLETENESS_LIMITATION_TEXT = Object.freeze({
  COMPLETENESS_NOT_ESTABLISHED: "Nothing proves that every consequential agent action was routed through Intentrax. A proof covers only the action it records.",
  COMPLETENESS_SCOPED_TO_RECONCILED_SYSTEM: "Completeness was checked by reconciliation for one connected system and period, named in the reconciliation report: every action by the agent's credentials that the system's own log shows in that period has an Intentrax record, and every admitted record was matched. Actions in other systems, by other credentials, or missing from that log are not covered.",
  COMPLETENESS_GAPS_FLAGGED: "A reconciliation report for this record's system and period found actions without an Intentrax record, or records without a matching action. Each one is listed in the report.",
  COMPLETENESS_TAIL_NOT_ANCHORED: "The record sequence was checked up to the last record shown. Until stream heads are published in a transparency log, records issued after it could be withheld without detection.",
});

export const COMPLETENESS_RECONCILIATION = Object.freeze({ ...RECONCILIATION_RESULT, NOT_SUPPLIED: "NOT_SUPPLIED" });
export const COMPLETENESS_SEQUENCE = Object.freeze({ CONTIGUOUS: "CONTIGUOUS", GAPS: "GAPS", FORKED: "FORKED", NOT_CHECKED: "NOT_CHECKED" });

export const COMPLETENESS_REASON = Object.freeze({
  RECORD_NOT_SEQUENCED: "RECORD_NOT_SEQUENCED",
  RECORD_NOT_IN_EXPORT_AT_ITS_NUMBER: "RECORD_NOT_IN_EXPORT_AT_ITS_NUMBER",
  SEQUENCE_EXPORT_NOT_VERIFIED: "SEQUENCE_EXPORT_NOT_VERIFIED",
  RECONCILIATION_REPORT_NOT_VERIFIED: "RECONCILIATION_REPORT_NOT_VERIFIED",
  RECORD_SYSTEM_NOT_NAMED: "RECORD_SYSTEM_NOT_NAMED",
  RECORD_SYSTEM_NOT_MAPPED: "RECORD_SYSTEM_NOT_MAPPED",
  NO_APPLICABLE_RECONCILIATION_REPORT: "NO_APPLICABLE_RECONCILIATION_REPORT",
  RECONCILIATION_REPORTS_AMBIGUOUS: "RECONCILIATION_REPORTS_AMBIGUOUS",
  RECORD_NOT_IN_CONTIGUOUS_RANGE: "RECORD_NOT_IN_CONTIGUOUS_RANGE",
  RECONCILIATION_INVENTORY_INCOMPLETE: "RECONCILIATION_INVENTORY_INCOMPLETE",
});
const R = COMPLETENESS_REASON;

const SEQUENCE_RANK = { CONTIGUOUS: 1, GAPS: 2, FORKED: 3 };
const sortedUnique = (values) => [...new Set(values)].sort();

// sequenceRecordFromProof builds a sequence record from a proof export that
// verify-proof checked: trusted is its TRUSTED PASS. The aep_hash is
// recomputed from the canonical AEP, and the record_sequence and
// admission_binding members are read from the signed bytes. A malformed
// record_sequence makes the record untrusted (verify-proof fails it closed).
export function sequenceRecordFromProof(proofRecord, trusted) {
  const canonical = proofRecord?.canonical_aep_json ?? "";
  const tenantId = proofRecord?.tenant_id ?? "";
  const aepHash = aepHashOf(canonical);
  const { sequence, invalid } = sealedRecordSequence(canonical, { tenantId, aepHash });
  let admission = null;
  try {
    const { binding } = sealedAdmissionBinding(canonical);
    if (binding) {
      admission = { admission_status: binding.admission_status, decided_at: binding.decided_at, idempotency_key_hash: binding.idempotency_key_hash };
      if (binding.tool?.server_id) admission.server_id = binding.tool.server_id;
    }
  } catch {
    admission = null;
  }
  return {
    aep_hash: aepHash,
    tenant_id: tenantId,
    trusted: trusted === true && invalid.length === 0 && aepHash === proofRecord?.aep_hash,
    record_sequence: sequence,
    admission,
  };
}

// uncheckedCompleteness is the block for a record that seals a
// record_sequence when nothing else was supplied (verify-proof on one proof,
// the hosted verify page); null for a record without one, whose assessment
// stays exactly as before.
export function uncheckedCompleteness(record) {
  if (!record?.record_sequence) return null;
  return { reconciliation: COMPLETENESS_RECONCILIATION.NOT_SUPPLIED, sequence: COMPLETENESS_SEQUENCE.NOT_CHECKED, reasons: [] };
}

// assessCompleteness applies §3.5 to one verified record:
//   record   {aep_hash, tenant_id, record_sequence, admission} (as
//            sequenceRecordFromProof builds it)
//   exports  range exports, each an array of sequence records
//   reports  [{report, inventory?}] signed reconciliation reports
//   keys     EFFECT_VERIFIER key resolver
//   systems  {server_id: connector_id}: the relying party's mapping of the
//            record's MCP server to a connector (§3.5 "mapped to the
//            connector"). Without it no report applies.
// Returns {reconciliation, sequence, report_id?, record_flag?, reasons}, or
// null when the record seals no record_sequence and nothing was supplied.
export function assessCompleteness(record, { exports = [], reports = [], keys = null, systems = {} } = {}) {
  const seq = record?.record_sequence;
  if (!seq) {
    if (exports.length === 0 && reports.length === 0) return null;
    return { reconciliation: COMPLETENESS_RECONCILIATION.NOT_SUPPLIED, sequence: COMPLETENESS_SEQUENCE.NOT_CHECKED, reasons: [R.RECORD_NOT_SEQUENCED] };
  }
  const reasons = [];
  let sequence = COMPLETENESS_SEQUENCE.NOT_CHECKED;
  for (const records of exports) {
    const hashes = sequenceHashesAt(records, seq.stream_id, seq.sequence_number);
    if (hashes.length === 0) continue;
    const report = checkSequence(records);
    let result;
    if (report.result === SEQUENCE_RESULT.VERIFICATION_FAILED) {
      reasons.push(R.SEQUENCE_EXPORT_NOT_VERIFIED);
      continue;
    }
    if (!hashes.includes(record.aep_hash)) {
      // The stream shows another record at this record's number.
      reasons.push(R.RECORD_NOT_IN_EXPORT_AT_ITS_NUMBER);
      result = SEQUENCE_RESULT.FORKED;
    } else {
      result = report.result;
    }
    if (sequence === COMPLETENESS_SEQUENCE.NOT_CHECKED || SEQUENCE_RANK[result] > SEQUENCE_RANK[sequence]) sequence = result;
  }

  let reconciliation = COMPLETENESS_RECONCILIATION.NOT_SUPPLIED;
  let reportId;
  let recordFlag;
  if (reports.length > 0) {
    const checks = checkReconciliations(reports.map((r) => ({ report: r.report, inventory: r.inventory ?? null, exports, systems })), keys);
    for (const c of checks) if (c.status !== CHECK_STATUS.VERIFIED) reasons.push(`${R.RECONCILIATION_REPORT_NOT_VERIFIED}:${c.code}`);
    const serverId = record.admission?.server_id;
    const connector = serverId !== undefined && Object.hasOwn(systems, serverId) ? systems[serverId] : undefined;
    const decided = record.admission?.decided_at;
    if (serverId === undefined || decided === undefined) reasons.push(R.RECORD_SYSTEM_NOT_NAMED);
    else if (connector === undefined) reasons.push(R.RECORD_SYSTEM_NOT_MAPPED);
    else {
      const applicable = checks.filter((c) => c.status === CHECK_STATUS.VERIFIED && c.payload.tenant_id === record.tenant_id && c.payload.system.connector_id === connector
        && inPeriod(decided, c.payload.period)
        && c.payload.records.streams.some((st) => st.stream_id === seq.stream_id && seq.sequence_number >= st.first_sequence && seq.sequence_number <= st.last_sequence));
      if (applicable.length === 0) reasons.push(R.NO_APPLICABLE_RECONCILIATION_REPORT);
      else if (applicable.length > 1) reasons.push(R.RECONCILIATION_REPORTS_AMBIGUOUS);
      else if (sequence !== COMPLETENESS_SEQUENCE.CONTIGUOUS) reasons.push(R.RECORD_NOT_IN_CONTIGUOUS_RANGE);
      else {
        const p = applicable[0].payload;
        reconciliation = p.result;
        reportId = p.report_id;
        recordFlag = p.unmatched_records.find((u) => u.aep_hash === record.aep_hash)?.flag;
        if (reconciliation === COMPLETENESS_RECONCILIATION.INVENTORY_INCOMPLETE) reasons.push(R.RECONCILIATION_INVENTORY_INCOMPLETE);
      }
    }
  }
  const block = { reconciliation, sequence };
  if (reportId !== undefined) block.report_id = reportId;
  if (recordFlag !== undefined) block.record_flag = recordFlag;
  block.reasons = sortedUnique(reasons);
  return block;
}

function inPeriod(t, period) {
  const ns = (s) => {
    try {
      return parseTime(s);
    } catch {
      return undefined;
    }
  };
  const at = ns(t);
  const start = ns(period.start);
  const end = ns(period.end);
  return at !== undefined && start !== undefined && end !== undefined && at >= start && at < end;
}

// completenessLimitationCodes is §4: the limitation codes of an assessment
// after a completeness block applies. COMPLETENESS_NOT_ESTABLISHED becomes
// COMPLETENESS_SCOPED_TO_RECONCILED_SYSTEM (COMPLETE) or
// COMPLETENESS_GAPS_FLAGGED (GAPS_FLAGGED) in place; any sequence or
// reconciliation check adds COMPLETENESS_TAIL_NOT_ANCHORED (pre-R7).
export function completenessLimitationCodes(codes, block) {
  if (!block) return [...codes];
  const replacement = block.reconciliation === COMPLETENESS_RECONCILIATION.COMPLETE ? COMPLETENESS_LIMITATION.SCOPED_TO_RECONCILED_SYSTEM
    : block.reconciliation === COMPLETENESS_RECONCILIATION.GAPS_FLAGGED ? COMPLETENESS_LIMITATION.GAPS_FLAGGED : COMPLETENESS_LIMITATION.NOT_ESTABLISHED;
  const out = codes.map((c) => (c === COMPLETENESS_LIMITATION.NOT_ESTABLISHED ? replacement : c));
  const checked = block.sequence !== COMPLETENESS_SEQUENCE.NOT_CHECKED || block.reconciliation !== COMPLETENESS_RECONCILIATION.NOT_SUPPLIED;
  if (checked && !out.includes(COMPLETENESS_LIMITATION.TAIL_NOT_ANCHORED)) out.push(COMPLETENESS_LIMITATION.TAIL_NOT_ANCHORED);
  return out;
}

// applyCompleteness attaches the block to a verification assessment and
// applies §4 to its limitations. The verdict and every dimension row are
// unchanged. A null block returns the assessment itself.
export function applyCompleteness(assessment, block) {
  if (!block) return assessment;
  const texts = new Map(assessment.limitations.map((l) => [l.code, l.text]));
  const codes = completenessLimitationCodes(assessment.limitations.map((l) => l.code), block);
  return {
    ...assessment,
    limitations: codes.map((code) => ({ code, text: Object.hasOwn(COMPLETENESS_LIMITATION_TEXT, code) ? COMPLETENESS_LIMITATION_TEXT[code] : texts.get(code) })),
    completeness: block,
  };
}
