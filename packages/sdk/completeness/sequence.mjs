// Per-tenant record sequence (docs/architecture/specs/08-completeness-sequence-reconciliation.md
// §2 and §5, approved 2026-11-28 with S-1…S-5).
//
// - sealedRecordSequence: the trailing AEP member record_sequence
//   (intentrax.aep.record_sequence/0.1), read from the signed canonical AEP
//   bytes. A present member that is malformed or out of contract fails closed
//   (spec 00 §9.7). A proof without it is unaffected.
// - checkSequence: gap / duplicate / fork / chain-break detection over the
//   records of one range export (§2.4), producing
//   intentrax.completeness.sequence_report/0.1.
//
// Port-parity with the Go verifier (engine/internal/registrylayer/persistence/
// record_sequence.go, engine/internal/verificationinfra/offlineproof/
// completeness.go): same invalid-field names, reasons and report bytes, pinned
// by docs/architecture/specs/vectors/08-completeness-cases.json.
//
// Library only. verify-proof and a verify-sequence command wire it in an SDK
// release.

import { createHash } from "node:crypto";

import { withoutTrailingAssuranceTarget } from "../assurance/index.mjs";
import { PROFILE_INT, serialize, validHash } from "../envelope/index.mjs";

export const RECORD_SEQUENCE_PROFILE = "intentrax.aep.record_sequence/0.1";
export const SEQUENCE_REPORT_SCHEMA_VERSION = "intentrax.completeness.sequence_report/0.1";
export const RANGE_EXPORT_SCHEMA_VERSION = "intentrax.completeness.range_export/0.1";
export const AEP_HASH_DOMAIN = "INTENTRAX_PROOF_CANONICAL_AEP_V1";
// A stream's first number is a uniformly random offset in [1, 2^40] (§2.3).
export const MAX_START_OFFSET = 2 ** 40;

export const SEQUENCE_RESULT = Object.freeze({
  CONTIGUOUS: "CONTIGUOUS",
  GAPS: "GAPS",
  FORKED: "FORKED",
  VERIFICATION_FAILED: "VERIFICATION_FAILED",
});

// Exit codes of verify-sequence (§2.4).
export const SEQUENCE_EXIT = Object.freeze({ CONTIGUOUS: 0, GAPS: 30, FORKED: 31, VERIFICATION_FAILED: 14, USAGE: 64 });

// Reasons of a VERIFICATION_FAILED sequence report.
export const SEQUENCE_REASON = Object.freeze({
  EXPORT_EMPTY: "EXPORT_EMPTY",
  EXPORT_MIXES_STREAMS: "EXPORT_MIXES_STREAMS",
  STREAM_MISMATCH: "STREAM_MISMATCH",
  RECORD_NOT_VERIFIED: "RECORD_NOT_VERIFIED",
  RECORD_NOT_SEQUENCED: "RECORD_NOT_SEQUENCED",
  RECORD_SEQUENCE_INVALID: "RECORD_SEQUENCE_INVALID",
  DUPLICATE_AEP_HASH_INCONSISTENT: "DUPLICATE_AEP_HASH_INCONSISTENT",
});

const STREAM_NAME = /^[a-z0-9-]{1,32}$/;
const REQUIRED = ["binding_profile", "sequence_number", "stream_id"];
const OPTIONAL = ["previous_aep_hash"];
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const nonEmpty = (v) => typeof v === "string" && v !== "";
const sortedUnique = (values) => [...new Set(values)].sort();
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// validStreamId: <tenant_id>/<stream>, stream matching [a-z0-9-]{1,32}. With
// tenantId, the prefix must be exactly that tenant.
export function validStreamId(streamId, tenantId) {
  if (!nonEmpty(streamId)) return false;
  const slash = streamId.lastIndexOf("/");
  if (slash <= 0) return false;
  const tenant = streamId.slice(0, slash);
  if (tenantId !== undefined && tenant !== tenantId) return false;
  return STREAM_NAME.test(streamId.slice(slash + 1));
}

// recordSequenceInvalidFields validates one record_sequence member (§2.1,
// §5.1) of the record with tenant tenantId and aep_hash aepHash. It returns
// sorted invalid-field names; [] means valid.
export function recordSequenceInvalidFields(member, { tenantId, aepHash } = {}) {
  if (!isObject(member)) return ["record_sequence"];
  if (!REQUIRED.every((k) => own(member, k)) || !Object.keys(member).every((k) => REQUIRED.includes(k) || OPTIONAL.includes(k))) {
    return ["record_sequence.members"];
  }
  const fields = [];
  if (member.binding_profile !== RECORD_SEQUENCE_PROFILE) fields.push("record_sequence.binding_profile");
  const n = member.sequence_number;
  const numberOk = typeof n === "number" && Number.isSafeInteger(n) && n >= 1;
  if (!numberOk) fields.push("record_sequence.sequence_number");
  if (!nonEmpty(tenantId) || !validStreamId(member.stream_id, tenantId)) fields.push("record_sequence.stream_id");
  if (own(member, "previous_aep_hash")) {
    // A record that links a predecessor is not its stream's first, so it
    // cannot carry number 1; and it can never link itself.
    const p = member.previous_aep_hash;
    if (!validHash(p) || p === aepHash || (numberOk && n === 1)) fields.push("record_sequence.previous_aep_hash");
  } else if (numberOk && n > MAX_START_OFFSET) {
    // A first record's number is its stream's start offset, in [1, 2^40].
    fields.push("record_sequence.sequence_number");
  }
  return sortedUnique(fields);
}

// orderedSequence returns the member in its canonical (lexicographic) order.
function orderedSequence(m) {
  const out = { binding_profile: m.binding_profile };
  if (own(m, "previous_aep_hash")) out.previous_aep_hash = m.previous_aep_hash;
  out.sequence_number = m.sequence_number;
  out.stream_id = m.stream_id;
  return out;
}

// sealedRecordSequence extracts aep.record_sequence from a verified canonical
// AEP. It returns {sequence: null, invalid: []} when the AEP carries none (or
// is not a JSON object), {sequence, invalid: []} when it is valid, and
// {sequence: null, invalid: [...]} when it is present but malformed: the
// caller must then fail verification closed.
//
// The member must be the AEP's last member and must appear in its exact
// canonical bytes (`,"record_sequence":` + JCS(member) + `}`), or be followed
// only by a valid assurance_target (spec 00 §9.3, spec 09 §3.1): numbers like
// 1.0 or 1e6, or members out of order, are "record_sequence.encoding".
export function sealedRecordSequence(canonicalAepJson, { tenantId, aepHash } = {}) {
  let aep;
  try {
    aep = JSON.parse(canonicalAepJson);
  } catch {
    return { sequence: null, invalid: [] };
  }
  if (!isObject(aep) || !own(aep, "record_sequence")) return { sequence: null, invalid: [] };
  const member = aep.record_sequence;
  const invalid = recordSequenceInvalidFields(member, { tenantId, aepHash });
  if (invalid.length > 0) return { sequence: null, invalid };
  const sequence = orderedSequence(member);
  if (!withoutTrailingAssuranceTarget(canonicalAepJson).endsWith(',"record_sequence":' + serialize(sequence, PROFILE_INT) + "}")) {
    return { sequence: null, invalid: ["record_sequence.encoding"] };
  }
  return { sequence, invalid: [] };
}

// aepHashOf recomputes a record's aep_hash from its canonical AEP (C4.3).
export function aepHashOf(canonicalAepJson) {
  return createHash("sha256").update(AEP_HASH_DOMAIN + canonicalAepJson, "utf8").digest("hex");
}

// parseRangeExport decodes the range-export container
// intentrax.completeness.range_export/0.1: {schema_version, stream_id,
// proofs: [<proof export>, …]}. Each proof export is verified on its own by
// verify-proof; the container is never trusted. Throws on a malformed
// container.
export function parseRangeExport(raw) {
  let value = raw;
  if (typeof raw === "string" || raw instanceof Uint8Array) {
    const text = typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8");
    value = JSON.parse(text.replace(/^﻿/, ""));
  }
  const names = ["proofs", "schema_version", "stream_id"];
  if (!isObject(value) || !names.every((k) => own(value, k)) || Object.keys(value).some((k) => !names.includes(k))) {
    throw new Error("range export must be exactly {schema_version, stream_id, proofs}");
  }
  if (value.schema_version !== RANGE_EXPORT_SCHEMA_VERSION) throw new Error(`range export schema_version must be ${RANGE_EXPORT_SCHEMA_VERSION}`);
  if (!validStreamId(value.stream_id)) throw new Error("range export stream_id must be <tenant_id>/<stream>");
  if (!Array.isArray(value.proofs) || value.proofs.length === 0 || !value.proofs.every(isObject)) {
    throw new Error("range export proofs must be a non-empty array of proof exports");
  }
  return { streamId: value.stream_id, proofs: value.proofs };
}

// checkSequence applies §2.4 to the records of one range export. Each record
// is {aep_hash, tenant_id, trusted, record_sequence, admission?}:
//   - trusted is verify-proof's outcome for that proof export: integrity
//     PASS and signer trust TRUSTED. Anything else is VERIFICATION_FAILED.
//   - record_sequence is the sealed member (null when absent), validated
//     again here.
// options.streamId, when given, is the stream the export claims.
//
// The report is intentrax.completeness.sequence_report/0.1. Beside gaps and
// forks (one number, several records) it lists chain_breaks: a record whose
// previous_aep_hash differs from the record before it, or a second stream
// start (no previous_aep_hash) after the lowest number. Both are FORKED.
// Result precedence: VERIFICATION_FAILED > FORKED > GAPS > CONTIGUOUS.
export function checkSequence(records, { streamId } = {}) {
  const reasons = [];
  const list = Array.isArray(records) ? records : [];
  if (list.length === 0) reasons.push(SEQUENCE_REASON.EXPORT_EMPTY);
  const byHash = new Map();
  for (const r of list) {
    const hash = typeof r?.aep_hash === "string" ? r.aep_hash : "";
    if (r?.trusted !== true) reasons.push(`${SEQUENCE_REASON.RECORD_NOT_VERIFIED}:${hash}`);
    if (r?.record_sequence === null || r?.record_sequence === undefined) {
      reasons.push(`${SEQUENCE_REASON.RECORD_NOT_SEQUENCED}:${hash}`);
      continue;
    }
    if (recordSequenceInvalidFields(r.record_sequence, { tenantId: r.tenant_id, aepHash: hash }).length > 0 || !validHash(hash)) {
      reasons.push(`${SEQUENCE_REASON.RECORD_SEQUENCE_INVALID}:${hash}`);
      continue;
    }
    const member = orderedSequence(r.record_sequence);
    if (streamId !== undefined && member.stream_id !== streamId) reasons.push(`${SEQUENCE_REASON.STREAM_MISMATCH}:${hash}`);
    const seen = byHash.get(hash);
    if (seen !== undefined) {
      // The same record twice counts once; aep_hash covers the AEP bytes, so
      // two different members under one hash are an inconsistent export.
      if (serialize(seen, PROFILE_INT) !== serialize(member, PROFILE_INT)) reasons.push(`${SEQUENCE_REASON.DUPLICATE_AEP_HASH_INCONSISTENT}:${hash}`);
      continue;
    }
    byHash.set(hash, member);
  }
  const streams = new Set([...byHash.values()].map((m) => m.stream_id));
  if (streamId === undefined && streams.size > 1) reasons.push(SEQUENCE_REASON.EXPORT_MIXES_STREAMS);
  if (reasons.length > 0) {
    return { schema_version: SEQUENCE_REPORT_SCHEMA_VERSION, result: SEQUENCE_RESULT.VERIFICATION_FAILED, gaps: [], forks: [], chain_breaks: [], reasons: sortedUnique(reasons) };
  }

  const byNumber = new Map();
  for (const [hash, m] of byHash) {
    if (!byNumber.has(m.sequence_number)) byNumber.set(m.sequence_number, []);
    byNumber.get(m.sequence_number).push({ hash, member: m });
  }
  for (const entries of byNumber.values()) entries.sort((a, b) => cmp(a.hash, b.hash));
  const numbers = [...byNumber.keys()].sort((a, b) => a - b);
  const gaps = [];
  const forks = [];
  const chainBreaks = [];
  for (let i = 0; i < numbers.length; i++) {
    const n = numbers[i];
    const here = byNumber.get(n);
    if (i > 0 && n > numbers[i - 1] + 1) gaps.push({ after: numbers[i - 1], before: n });
    if (here.length > 1) {
      forks.push({ sequence_number: n, aep_hashes: here.map((e) => e.hash) });
      continue;
    }
    if (i === 0) continue;
    const record = here[0].member;
    const before = byNumber.get(n - 1);
    const predecessor = before !== undefined && before.length === 1 ? before[0].hash : undefined;
    if (!own(record, "previous_aep_hash")) {
      // A second stream start inside one stream.
      chainBreaks.push(predecessor === undefined ? { sequence_number: n } : { sequence_number: n, expected_previous_aep_hash: predecessor });
    } else if (predecessor !== undefined && record.previous_aep_hash !== predecessor) {
      chainBreaks.push({ sequence_number: n, previous_aep_hash: record.previous_aep_hash, expected_previous_aep_hash: predecessor });
    }
  }
  const first = numbers[0];
  const last = numbers[numbers.length - 1];
  let result = SEQUENCE_RESULT.CONTIGUOUS;
  if (forks.length > 0 || chainBreaks.length > 0) result = SEQUENCE_RESULT.FORKED;
  else if (gaps.length > 0) result = SEQUENCE_RESULT.GAPS;
  return {
    schema_version: SEQUENCE_REPORT_SCHEMA_VERSION,
    stream_id: [...streams][0],
    first_sequence: first,
    last_sequence: last,
    first_aep_hash: byNumber.get(first)[0].hash,
    last_aep_hash: byNumber.get(last)[0].hash,
    result,
    gaps,
    forks,
    chain_breaks: chainBreaks,
    reasons: [],
  };
}

// sequenceExitCode maps a sequence report result to verify-sequence's exit.
export function sequenceExitCode(result) {
  return Object.hasOwn(SEQUENCE_EXIT, result) && result !== "USAGE" ? SEQUENCE_EXIT[result] : SEQUENCE_EXIT.VERIFICATION_FAILED;
}

// sequenceHashesAt returns the distinct aep_hashes the records hold at
// number n in stream streamId, sorted (valid members only). Used to place one
// proof in an export.
export function sequenceHashesAt(records, streamId, n) {
  const hashes = new Set();
  for (const r of Array.isArray(records) ? records : []) {
    const m = r?.record_sequence;
    if (!isObject(m) || typeof r.aep_hash !== "string" || recordSequenceInvalidFields(m, { tenantId: r.tenant_id, aepHash: r.aep_hash }).length > 0) continue;
    if (m.stream_id === streamId && m.sequence_number === n) hashes.add(r.aep_hash);
  }
  return [...hashes].sort();
}
