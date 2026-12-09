// EXECUTION_ATTESTED (docs/architecture/specs/05-executor-attestation.md §6,
// as amended in §11). An executor, a separate component that alone holds the
// tool credential, signs intentrax.execution_statement/0.1 envelopes:
// - what it sent and what came back (execution statements: IN_PROGRESS,
//   COMPLETED, TOOL_ERROR, TRANSPORT_ERROR, TIMEOUT);
// - or that it refused to send anything (REFUSED).
// The statements travel as proof-export attachments (00 §8). The export is
// unsigned, so authenticity is checked first (rows 1 and 2), and a statement
// that fails it can never produce CONTRADICTED or ATTESTED.
//
// Library only. verify-proof wires it in an SDK release.

import { PROFILE_ANY, PURPOSE, digest, parseEnvelope, parseJson, parseTime, serialize, verifyCommitment, verifyEnvelope } from "../envelope/index.mjs";
import { parseDirectoryDocument, selfAssertedDirectoryKeys } from "../preapproval/directory.mjs";
import { ASSURANCE_LIMITATION_TEXT, deriveAssuranceVerdict } from "../index.js";

export const EXECUTION_STATEMENT_PAYLOAD_TYPE = "intentrax.execution_statement/0.1";
export const DOMAIN_MCP_TOOL_RESULT = "INTENTRAX_MCP_TOOL_RESULT_V0_1";
export const DIMENSION = "EXECUTION_ATTESTED";

export const OUTCOME = Object.freeze({
  IN_PROGRESS: "IN_PROGRESS",
  COMPLETED: "COMPLETED",
  TOOL_ERROR: "TOOL_ERROR",
  TRANSPORT_ERROR: "TRANSPORT_ERROR",
  TIMEOUT: "TIMEOUT",
  REFUSED: "REFUSED",
});
const TERMINAL = new Set([OUTCOME.COMPLETED, OUTCOME.TOOL_ERROR, OUTCOME.TRANSPORT_ERROR, OUTCOME.TIMEOUT]);
const WITH_RESULT = new Set([OUTCOME.COMPLETED, OUTCOME.TOOL_ERROR]);
export const REFUSAL_REASONS = Object.freeze(["NO_ADMITTED_RECORD", "RECORD_NOT_AUTHENTIC", "RECORD_DENIED", "RECORD_EXPIRED", "RECORD_ALREADY_USED", "ARGUMENTS_MISMATCH", "TOOL_MISMATCH", "TOOL_DEFINITION_DRIFT"]);
const SIGNATURE_SCHEMES = new Set(["HMAC_SHA256_SHARED_SECRET", "ED25519", "ECDSA_P256_SHA256", "RSA_PKCS1V15_SHA256", "JWS"]);

// Row-1 details (EXECUTION_STATEMENT_INVALID:<detail>).
export const STATEMENT_INVALID = Object.freeze({
  MALFORMED: "MALFORMED",
  TENANT_MISMATCH: "TENANT_MISMATCH",
  RECORD_MISMATCH: "RECORD_MISMATCH",
  ADMISSION_MISMATCH: "ADMISSION_MISMATCH",
  REFUSED_IN_CHAIN: "REFUSED_IN_CHAIN",
  TIME_INVALID: "EXECUTION_TIME_INVALID",
  SIGNATURE_INVALID: "SIGNATURE_INVALID",
  SIGNER_KEY_MISMATCH: "SIGNER_KEY_MISMATCH",
  SIGNER_PURPOSE_MISMATCH: "SIGNER_PURPOSE_MISMATCH",
  KEY_NOT_VALID_AT_SIGNING_TIME: "KEY_NOT_VALID_AT_SIGNING_TIME",
});
const I = STATEMENT_INVALID;

export const EXECUTION_LIMITATION_TEXT = Object.freeze({
  RESULT_IS_TOOL_RESPONSE_NOT_EFFECT: "The executor attests what it sent to the tool and what the tool returned. A tool's response is not proof of the downstream effect; that is assessed under EFFECT_CONFIRMED.",
  EXECUTOR_OPERATED_BY_TENANT: "The executor that attests this execution is operated by the tenant, not by Intentrax. It is a separate component that holds the tool credential, but the tenant controls it.",
});

const HEX64 = /^[0-9a-f]{64}$/;
const STATEMENT_ID = /^exs_[0-9A-HJKMNP-TV-Z]{26}$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const nonEmpty = (v) => typeof v === "string" && v !== "";
const members = (o, required, optional = []) => isObject(o) && required.every((k) => own(o, k)) && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));
const byHash = (a, b) => (a.envelopeHash < b.envelopeHash ? -1 : a.envelopeHash > b.envelopeHash ? 1 : 0);

// resultHash is spec 05 §3: D("INTENTRAX_MCP_TOOL_RESULT_V0_1", the JSON-RPC
// result object minus "_meta"), JCS-ANY.
export function resultHash(result) {
  if (!isObject(result)) throw new Error("tool result must be a JSON object");
  const rest = Object.create(null);
  for (const [k, v] of Object.entries(result)) if (k !== "_meta") rest[k] = v;
  return digest(DOMAIN_MCP_TOOL_RESULT, rest, PROFILE_ANY);
}

// decodeStatement checks the payload shape of spec 05 §3. Throws with a
// row-1 detail.
export function decodeStatement(p) {
  const bad = (detail = I.MALFORMED) => {
    throw Object.assign(new Error(`execution statement invalid: ${detail}`), { detail });
  };
  const required = ["admission", "attested_at", "ended_at", "executor", "outcome", "schema_version", "sequence", "started_at", "statement_id", "tenant_id"];
  const optional = ["call", "call_commitment", "previous_statement_hash", "provider_events", "record"];
  if (!members(p, required, optional) || p.schema_version !== EXECUTION_STATEMENT_PAYLOAD_TYPE) bad();
  if (!STATEMENT_ID.test(p.statement_id ?? "") || !nonEmpty(p.tenant_id)) bad();
  if (own(p, "call") === own(p, "call_commitment")) bad();
  if (own(p, "call") && !validCall(p.call)) bad();
  if (own(p, "call_commitment") && !HEX64.test(p.call_commitment ?? "")) bad();
  if (!members(p.executor, ["executor_id", "operator", "software"]) || !nonEmpty(p.executor.executor_id) || !["INTENTRAX", "TENANT"].includes(p.executor.operator)) bad();
  if (!members(p.executor.software, ["name", "version"], ["build_digest"]) || !nonEmpty(p.executor.software.name) || !nonEmpty(p.executor.software.version)
    || (own(p.executor.software, "build_digest") && !nonEmpty(p.executor.software.build_digest))) bad();
  const o = p.outcome;
  if (!isObject(o) || !Object.values(OUTCOME).includes(o.status)) bad();
  const refused = o.status === OUTCOME.REFUSED;
  const withResult = WITH_RESULT.has(o.status);
  if (!members(o, ["status", ...(refused ? ["refusal_reason"] : []), ...(withResult ? ["result_hash", "result_size_bytes"] : [])], refused ? [] : ["transcript_hash"])) bad();
  if (refused && !REFUSAL_REASONS.includes(o.refusal_reason)) bad();
  if (withResult && (!HEX64.test(o.result_hash ?? "") || !Number.isSafeInteger(o.result_size_bytes) || o.result_size_bytes < 0)) bad();
  if (own(o, "transcript_hash") && !HEX64.test(o.transcript_hash ?? "")) bad();
  const noRecord = refused && o.refusal_reason === "NO_ADMITTED_RECORD";
  if (own(p, "record")) {
    // A NO_ADMITTED_RECORD refusal names no record (spec 05 §3).
    if (noRecord) bad();
    if (!members(p.record, ["aep_hash", "execution_id", "registry_entry_id"]) || !HEX64.test(p.record.aep_hash ?? "") || !nonEmpty(p.record.execution_id) || !nonEmpty(p.record.registry_entry_id)) bad();
    // admission is copied from the record's admission_binding; a DENIED
    // binding has no execute_before, so the statement has none either.
    if (!members(p.admission, ["admission_request_hash"], ["execute_before"]) || !HEX64.test(p.admission.admission_request_hash ?? "")
      || (own(p.admission, "execute_before") && typeof p.admission.execute_before !== "string")) bad();
  } else {
    if (!noRecord) bad();
    if (!members(p.admission, [], ["admission_request_hash"]) || (own(p.admission, "admission_request_hash") && !HEX64.test(p.admission.admission_request_hash ?? ""))) bad();
  }
  if (own(p, "provider_events")) {
    if (!Array.isArray(p.provider_events) || p.provider_events.length === 0 || !p.provider_events.every(validProviderEvent)) bad();
  }
  if (!Number.isSafeInteger(p.sequence) || p.sequence < 1) bad();
  if (refused && (p.sequence !== 1 || own(p, "previous_statement_hash"))) bad(I.REFUSED_IN_CHAIN);
  if ((p.sequence > 1) !== own(p, "previous_statement_hash") || (own(p, "previous_statement_hash") && !HEX64.test(p.previous_statement_hash ?? ""))) bad();
  let started;
  let ended;
  let attested;
  try {
    started = parseTime(p.started_at);
    ended = parseTime(p.ended_at);
    attested = parseTime(p.attested_at);
  } catch {
    bad(I.TIME_INVALID);
  }
  return { payload: p, operator: p.executor.operator, status: o.status, refused, started, ended, attested };
}

function validCall(c) {
  return members(c, ["arguments_hash", "arguments_match", "server_id", "tool_name"], ["server_origin", "tool_definition_digest"])
    && HEX64.test(c.arguments_hash ?? "") && typeof c.arguments_match === "boolean" && nonEmpty(c.server_id) && nonEmpty(c.tool_name)
    && (!own(c, "server_origin") || nonEmpty(c.server_origin)) && (!own(c, "tool_definition_digest") || nonEmpty(c.tool_definition_digest));
}

function validProviderEvent(e) {
  if (!members(e, ["checked_by_executor", "event_id", "event_type", "payload_hash", "provider", "received_at", "signature_scheme", "third_party_checkable"])) return false;
  if (!nonEmpty(e.provider) || !nonEmpty(e.event_id) || !nonEmpty(e.event_type) || !HEX64.test(e.payload_hash ?? "")) return false;
  if (!SIGNATURE_SCHEMES.has(e.signature_scheme) || !["VERIFIED", "FAILED", "NOT_CHECKED"].includes(e.checked_by_executor) || typeof e.third_party_checkable !== "boolean") return false;
  // An HMAC signature is never checkable by a third party (spec 05 §5).
  if (e.signature_scheme.startsWith("HMAC_") && e.third_party_checkable) return false;
  try {
    parseTime(e.received_at);
  } catch {
    return false;
  }
  return true;
}

// assessExecutionAttested returns the EXECUTION_ATTESTED row.
//   record: {tenantID, aepHash, executionId, registryEntryId}
//   admission: the sealed admission_binding (null when the record has none)
//   inputs:
//     attachments: export attachments (raw JSON or parsed envelopes)
//     executorKeys: KeyResolver for INTENTRAX-operated executor keys
//       (EXECUTOR_ATTESTATION in published_key_set/1.2; a key pinned for
//       another purpose resolves with that purpose, so it is
//       SIGNER_PURPOSE_MISMATCH), or null
//     directories, pinnedDirectoryHeads, directoryKeys: the tenant key
//       directory, for TENANT-operated executor keys
//     openings: commitment openings {commitment, opening} (COMMITTED mode)
//     opened: preapproval openDisclosures() result (COMMITTED: the opened
//       tool and arguments_hash), or null
export function assessExecutionAttested(record, admission, inputs = {}) {
  const bound = boundStatements(record, inputs.attachments ?? []);
  if (admission === null || admission === undefined) {
    return bound.length === 0 ? row("NOT_ASSESSED", null, ["NO_IN_PATH_ENFORCEMENT_ATTESTATION"], ["EXECUTION_NOT_ATTESTED"]) : row("NOT_ASSESSED", null, ["NO_ADMISSION_BINDING"], ["EXECUTION_NOT_ATTESTED"]);
  }
  const refusedList = (list) => list.filter((s) => s.decoded?.refused).sort(byHash).map((s) => ({ refusal_reason: s.decoded.payload.outcome.refusal_reason, attested_at: s.decoded.payload.attested_at, envelope_hash: s.envelopeHash }));

  // Rows 1 and 2: authenticity of every bound statement, first.
  const keys = executorKeyResolvers(record.tenantID, inputs);
  let insufficient = "";
  for (const s of [...bound].sort(byHash)) {
    const detail = s.invalid ?? statementInvalid(s, record, admission);
    if (detail) return row("FAILED", null, [`EXECUTION_STATEMENT_INVALID:${detail}`], ["EXECUTION_NOT_ATTESTED"]);
    const auth = authenticate(s, keys);
    if (auth.invalid) return row("FAILED", null, [`EXECUTION_STATEMENT_INVALID:${auth.invalid}`], ["EXECUTION_NOT_ATTESTED"]);
    if (auth.insufficient && insufficient === "") insufficient = auth.insufficient;
  }
  if (insufficient !== "") return row("INSUFFICIENT_EVIDENCE", null, [insufficient], ["EXECUTION_NOT_ATTESTED"]);

  const E = bound.filter((s) => !s.decoded.refused);
  const R = bound.filter((s) => s.decoded.refused);
  const listed = { refused_attempts: refusedList(R) };
  const attestedRow = (result, reason, limitations, extra = {}) => row(result, "ENFORCEMENT_ATTESTED", [reason], limitations, { ...listed, ...extra });

  // Rows 3–5: the record's outcome.
  if (admission.admission_status === "DENIED") {
    return E.length === 0
      ? row("NOT_APPLICABLE", null, ["DENIED_BEFORE_EXECUTION"], [], listed)
      : attestedRow("CONTRADICTED", "EXECUTED_DESPITE_DENIAL", ["EXECUTION_NOT_ATTESTED"]);
  }
  if (bound.length === 0) return row("NOT_ASSESSED", null, ["NO_EXECUTION_STATEMENT"], ["EXECUTION_NOT_ATTESTED"]);

  // Rows 6–9 on execution statements only.
  const admitted = admittedCall(admission, inputs.opened);
  let decidedAt;
  let executeBefore;
  try {
    decidedAt = parseTime(admission.decided_at);
    executeBefore = parseTime(admission.execute_before);
  } catch {
    return row("FAILED", null, [`EXECUTION_STATEMENT_INVALID:${I.TIME_INVALID}`], ["EXECUTION_NOT_ATTESTED"]);
  }
  const withheld = [];
  for (const s of E) {
    const call = statementCall(s, inputs.openings ?? []);
    if (call === undefined) return row("FAILED", null, [`EXECUTION_STATEMENT_INVALID:${I.MALFORMED}`], ["EXECUTION_NOT_ATTESTED"]);
    // The executor's own mismatch assertion needs no admitted facts (row 6).
    if (call !== null && call.arguments_match !== true) {
      return attestedRow("CONTRADICTED", "EXECUTED_REQUEST_DIFFERS_FROM_ADMITTED", ["EXECUTION_NOT_ATTESTED"]);
    }
    if (call === null || admitted === null) {
      withheld.push(s);
      continue;
    }
    if (call.arguments_hash !== admitted.argumentsHash || call.tool_name !== admitted.toolName || call.server_id !== admitted.serverId) {
      return attestedRow("CONTRADICTED", "EXECUTED_REQUEST_DIFFERS_FROM_ADMITTED", ["EXECUTION_NOT_ATTESTED"]);
    }
  }
  for (const s of E) {
    const d = s.decoded;
    if (d.started < decidedAt || d.started >= executeBefore || d.ended < d.started) {
      return attestedRow("CONTRADICTED", "EXECUTION_OUTSIDE_ADMISSION_WINDOW", ["EXECUTION_NOT_ATTESTED"]);
    }
  }
  const terminal = E.filter((s) => TERMINAL.has(s.decoded.status));
  if (terminal.length > 1) return attestedRow("CONTRADICTED", "MULTIPLE_TERMINAL_STATEMENTS", ["EXECUTION_NOT_ATTESTED"]);
  if (E.length > 0 && !chainIntact(E)) return row("FAILED", "ENFORCEMENT_ATTESTED", ["STATEMENT_CHAIN_BROKEN"], ["EXECUTION_NOT_ATTESTED"], listed);

  // Rows 10–13.
  if (E.length > 0 && terminal.length === 0) return attestedRow("PENDING", "EXECUTION_NOT_FINAL", ["EXECUTION_NOT_ATTESTED"]);
  if (withheld.length > 0) return row("NOT_ASSESSED", null, ["FACTS_WITHHELD"], ["EXECUTION_NOT_ATTESTED"], listed);
  if (terminal.length === 1) {
    const t = terminal[0].decoded.payload;
    const limitations = ["RESULT_IS_TOOL_RESPONSE_NOT_EFFECT", ...(t.executor.operator === "TENANT" ? ["EXECUTOR_OPERATED_BY_TENANT"] : [])];
    return attestedRow("ATTESTED", `EXECUTION_ATTESTED:${t.outcome.status}`, limitations, {
      execution: {
        operator: t.executor.operator,
        executor_id: t.executor.executor_id,
        status: t.outcome.status,
        ...(own(t.outcome, "result_hash") ? { result_hash: t.outcome.result_hash } : {}),
        started_at: t.started_at,
        ended_at: t.ended_at,
        envelope_hash: terminal[0].envelopeHash,
      },
      ...(own(t, "provider_events") ? { provider_events: t.provider_events } : {}),
    });
  }
  // Row 13: only refused attempts; the latest one says why nothing was sent.
  const latest = [...R].sort((a, b) => (a.decoded.attested < b.decoded.attested ? -1 : a.decoded.attested > b.decoded.attested ? 1 : byHash(a, b))).at(-1);
  const limitations = ["RESULT_IS_TOOL_RESPONSE_NOT_EFFECT", ...(latest.decoded.operator === "TENANT" ? ["EXECUTOR_OPERATED_BY_TENANT"] : [])];
  return attestedRow("ATTESTED", `EXECUTION_REFUSED_BY_EXECUTOR:${latest.decoded.payload.outcome.refusal_reason}`, limitations);
}

// bindsExecutionStatements: whether any attachment is an execution statement
// naming this record (or a malformed one that does). A verifier replaces the
// EXECUTION_ATTESTED row only then, so an export whose statements all name
// other records keeps today's row (Go CheckExecutionAttested).
export function bindsExecutionStatements(record, attachments) {
  return boundStatements(record, attachments ?? []).length > 0;
}

function row(result, provenance, reasons, limitations, extra = {}) {
  return { dimension: DIMENSION, result, provenance, reasons, limitations, ...extra };
}

// boundStatements: execution-statement attachments that name this record.
// An envelope that does not parse still binds when its payload names the
// record (then it is malformed evidence, row 1); otherwise it is ignored.
function boundStatements(record, attachments) {
  const out = [];
  const seen = new Set();
  for (const item of attachments) {
    let raw;
    try {
      raw = typeof item === "string" ? item : serialize(item, PROFILE_ANY);
    } catch {
      continue;
    }
    let envelope;
    try {
      envelope = parseEnvelope(raw);
    } catch {
      if (namesRecord(raw, record.aepHash, true)) out.push({ raw, envelopeHash: "", invalid: I.MALFORMED });
      continue;
    }
    if (envelope.payloadType !== EXECUTION_STATEMENT_PAYLOAD_TYPE) continue;
    if (envelope.payload.record?.aep_hash !== record.aepHash) continue;
    // The same statement attached twice counts once. The key is the whole
    // envelope (payload and signatures), so a copy with another signature is
    // checked on its own, and the result does not depend on the order.
    const key = serialize({ payload: envelope.payload, payload_type: envelope.payloadType, signatures: [envelope.signature] }, PROFILE_ANY);
    if (seen.has(key)) continue;
    seen.add(key);
    const s = { raw, envelope, envelopeHash: envelope.envelopeHash };
    try {
      s.decoded = decodeStatement(envelope.payload);
    } catch (err) {
      s.invalid = err.detail ?? I.MALFORMED;
    }
    out.push(s);
  }
  return out;
}

function namesRecord(raw, aepHash, statementOnly) {
  try {
    const v = parseJson(raw, PROFILE_ANY);
    if (statementOnly && v?.payload_type !== EXECUTION_STATEMENT_PAYLOAD_TYPE) return false;
    return v?.payload?.record?.aep_hash === aepHash;
  } catch {
    return false;
  }
}

// statementInvalid: the record-only rules of row 1 for a decoded statement.
function statementInvalid(s, record, admission) {
  const p = s.decoded.payload;
  if (p.tenant_id !== record.tenantID) return I.TENANT_MISMATCH;
  if (p.record.execution_id !== record.executionId || p.record.registry_entry_id !== record.registryEntryId) return I.RECORD_MISMATCH;
  if (admission) {
    if (p.admission.admission_request_hash !== admission.admission_request_hash) return I.ADMISSION_MISMATCH;
    // execute_before is copied exactly: present with the same value, or
    // absent from both (a DENIED record).
    if ((admission.execute_before ?? null) !== (p.admission.execute_before ?? null)) return I.ADMISSION_MISMATCH;
    // The call follows the record's disclosure mode (spec 05 §3).
    const committed = admission.disclosure === "COMMITTED";
    if (committed !== own(p, "call_commitment")) return I.MALFORMED;
  }
  return "";
}

// authenticate: the signature and the executor key (rows 1 and 2). The
// operator says where the key must be pinned: INTENTRAX in the key set,
// TENANT in the tenant key directory.
function authenticate(s, keys) {
  const resolver = s.decoded.operator === "INTENTRAX" ? keys.intentrax : keys.tenant;
  const want = { payloadType: EXECUTION_STATEMENT_PAYLOAD_TYPE, signingTimeField: "attested_at", purpose: PURPOSE.EXECUTOR_ATTESTATION };
  let res;
  try {
    res = verifyEnvelope(s.raw, want, resolver ?? { resolveKey: () => undefined });
  } catch {
    return { invalid: I.TIME_INVALID };
  }
  if (!res.integrityOk) return { invalid: I.SIGNATURE_INVALID };
  if (res.code === "SIGNER_NOT_PINNED") return { insufficient: "EXECUTOR_KEY_NOT_PINNED" };
  if (res.code === "SIGNER_KEY_MISMATCH") return { invalid: I.SIGNER_KEY_MISMATCH };
  if (res.code === "SIGNER_PURPOSE_MISMATCH") return { invalid: I.SIGNER_PURPOSE_MISMATCH };
  const key = resolver.resolveKey(s.envelope.signature.keyId, s.envelope.signature.keyVersion);
  if (key?.revocationReason === "KEY_COMPROMISE") return { insufficient: "EXECUTOR_KEY_REVOKED_COMPROMISED" };
  if (res.code === "SIGNER_KEY_REVOKED" || res.code === "SIGNER_KEY_NOT_VALID_AT_SIGNING_TIME") return { invalid: I.KEY_NOT_VALID_AT_SIGNING_TIME };
  if (!res.trusted) return { invalid: I.SIGNATURE_INVALID };
  return {};
}

// executorKeyResolvers: INTENTRAX keys come from the caller (built from the
// key sets); TENANT keys from every trusted directory snapshot, merged so the
// strictest entry wins.
function executorKeyResolvers(tenantID, inputs) {
  const snapshots = [];
  for (const raw of inputs.directories ?? []) snapshots.push(...trustedSnapshots(tenantID, raw, inputs));
  return { intentrax: inputs.executorKeys ?? null, tenant: snapshots.length === 0 ? null : mergedResolver(snapshots) };
}

// trustedSnapshots: every way a directory document is trusted, as in the Go
// verifier. Up to each pinned head on its hash chain alone, and in full when
// the TENANT_KEY_DIRECTORY key vouches for it, so later revocations count.
function trustedSnapshots(tenantID, raw, inputs) {
  let doc = raw;
  if (typeof raw === "string") {
    try {
      doc = parseJson(raw, PROFILE_ANY);
    } catch {
      return [];
    }
  }
  const out = [];
  if ((inputs.pinnedDirectoryHeads ?? []).length > 0) {
    try {
      const snapshot = parseDirectoryDocument(doc, selfAssertedDirectoryKeys(doc));
      if (snapshot.tenantID === tenantID) {
        for (const pinned of inputs.pinnedDirectoryHeads) {
          try {
            out.push(snapshot.at(pinned));
          } catch {
            // this pinned head is not in the document
          }
        }
      }
    } catch {
      // not a valid chain
    }
  }
  if (inputs.directoryKeys) {
    try {
      const snapshot = parseDirectoryDocument(doc, inputs.directoryKeys);
      if (snapshot.tenantID === tenantID) out.push(snapshot);
    } catch {
      // not vouched
    }
  }
  return out;
}

function mergedResolver(snapshots) {
  const later = (a, b) => (a === undefined ? b : b === undefined ? a : a > b ? a : b);
  const earlier = (a, b) => (a === undefined ? b : b === undefined ? a : a < b ? a : b);
  return {
    resolveKey(keyId, keyVersion) {
      const found = snapshots.map((s) => s.resolveKey(keyId, keyVersion)).filter(Boolean);
      if (found.length === 0) return undefined;
      if (found.some((k) => k.publicKeyHex !== found[0].publicKeyHex || k.purpose !== found[0].purpose)) return undefined;
      return found.reduce((m, k) => ({
        ...m,
        validFrom: later(m.validFrom, k.validFrom),
        validUntil: earlier(m.validUntil, k.validUntil),
        revokedAt: earlier(m.revokedAt, k.revokedAt),
        revocationReason: m.revocationReason === "KEY_COMPROMISE" || k.revocationReason === "KEY_COMPROMISE" ? "KEY_COMPROMISE" : m.revocationReason || k.revocationReason || "",
      }));
    },
  };
}

// admittedCall: what the record admitted. PLAINTEXT from the binding;
// COMMITTED from the opened tool_commitment (null when not opened).
function admittedCall(admission, opened) {
  if (admission.disclosure === "COMMITTED") {
    if (!opened || !opened.report?.tool_commitment_opened || !nonEmpty(opened.toolName) || !HEX64.test(opened.argumentsHash ?? "")) return null;
    return { argumentsHash: opened.argumentsHash, toolName: opened.toolName, serverId: opened.serverId ?? "" };
  }
  if (!isObject(admission.tool) || !HEX64.test(admission.arguments_hash ?? "")) return null;
  return { argumentsHash: admission.arguments_hash, toolName: admission.tool.tool_name, serverId: admission.tool.server_id };
}

// statementCall: the statement's call. PLAINTEXT inline; COMMITTED from an
// opening of call_commitment (null when not opened, undefined when the
// opening is bad).
function statementCall(s, openings) {
  const p = s.decoded.payload;
  if (own(p, "call")) return p.call;
  const matching = openings.filter((o) => o.commitment === p.call_commitment);
  if (matching.length === 0) return null;
  // Any opening that reproduces the commitment is the call (they are all the
  // same value). Bad openings next to a good one change nothing, whatever the
  // order; bad openings alone are malformed evidence.
  for (const item of matching) {
    try {
      verifyCommitment(item.commitment, item.opening);
    } catch {
      continue;
    }
    if (item.opening?.field === "call" && validCall(item.opening.value)) return item.opening.value;
  }
  return undefined;
}

// chainIntact: execution statements form one chain 1..n, each linking the
// previous statement's envelope hash, and nothing follows a terminal one.
function chainIntact(E) {
  const bySeq = [...E].sort((a, b) => a.decoded.payload.sequence - b.decoded.payload.sequence);
  for (let i = 0; i < bySeq.length; i++) {
    const p = bySeq[i].decoded.payload;
    if (p.sequence !== i + 1) return false;
    if (i > 0 && p.previous_statement_hash !== bySeq[i - 1].envelopeHash) return false;
    if (i < bySeq.length - 1 && TERMINAL.has(bySeq[i].decoded.status)) return false;
  }
  return true;
}

// applyExecutionAttested puts the row into a verification assessment
// (spec 05 §6 and §11 A-2): it replaces the EXECUTION_ATTESTED row, and an
// ATTESTED result also removes EXECUTE_RECHECK_NOT_ATTESTED, because the
// executor's own hash comparison is the attested execute-time re-check. The
// verdict is derived again (a FAILED or CONTRADICTED row changes it).
// limitationText maps codes to texts for the assessment's limitations list.
export function applyExecutionAttested(assessment, r, limitationText = {}) {
  const attested = r.result === "ATTESTED";
  const assessments = assessment.assessments.map((a) => {
    // The row keeps its report details (execution, refused_attempts,
    // provider_events).
    if (a.dimension === DIMENSION) return { ...r };
    return attested ? { ...a, limitations: a.limitations.filter((c) => c !== "EXECUTE_RECHECK_NOT_ATTESTED") } : a;
  });
  const texts = { ...ASSURANCE_LIMITATION_TEXT, ...EXECUTION_LIMITATION_TEXT, ...limitationText };
  // EXECUTION_NOT_ATTESTED and EXECUTE_RECHECK_NOT_ATTESTED go only when the
  // execution is ATTESTED; every other result keeps the record's caveats.
  const codes = assessment.limitations.map((l) => l.code).filter((c) => !(attested && (c === "EXECUTION_NOT_ATTESTED" || c === "EXECUTE_RECHECK_NOT_ATTESTED")));
  for (const c of r.limitations) if (!codes.includes(c)) codes.push(c);
  const old = new Map(assessment.limitations.map((l) => [l.code, l.text]));
  const verdict = deriveAssuranceVerdict(Object.fromEntries(assessments.map((a) => [a.dimension, a.result])), assessment.assurance_profile);
  return { ...assessment, verdict, assessments, limitations: codes.map((code) => ({ code, text: old.get(code) ?? texts[code] })) };
}
