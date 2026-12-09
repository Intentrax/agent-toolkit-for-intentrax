// Execution replay (docs/architecture/specs/06-replay.md §4).
//
// Checks that a replay transcript (intentrax.replay.execution_transcript/0.1)
// is the one the executor signed: the transcript names the record and the
// terminal execution statement, hashes to the statement's transcript_hash
// when it carries one, and its request and response hash to the statement's
// arguments_hash and result_hash. TRANSCRIPT_MATCH proves the recorded
// request and response are the ones the executor signed, not that the tool's
// response was true (spec 07 does that for effects).
//
// For DETERMINISTIC connectors a caller-supplied local connector re-runs the
// recorded arguments: RE_EXECUTED_MATCH when its result hashes to the
// signed result_hash. The connector interface only ever receives the
// recorded arguments and a reader for the transcript's content-addressed
// fixtures; replay never calls a live system and never repeats a side effect.
// Checking the connector artifact against code_digest and sandboxing it with
// no network is the caller's (the CLI's) job: this module compares the
// digest the caller computed with the one the transcript names.
//
// The Go port is engine/internal/verificationinfra/offlineproof/replay.go.
import { createHash } from "node:crypto";

import { PROFILE_ANY, digest, parseEnvelope, verifyCommitment } from "../envelope/index.mjs";
import { argumentsHash } from "../preapproval/index.mjs";
import { assessExecutionAttested, resultHash } from "../execution/index.mjs";

export const EXECUTION_TRANSCRIPT_SCHEMA_VERSION = "intentrax.replay.execution_transcript/0.1";
export const EXECUTION_REPORT_SCHEMA_VERSION = "intentrax.replay.execution_report/0.1";
export const DOMAIN_REPLAY_TRANSCRIPT = "INTENTRAX_REPLAY_TRANSCRIPT_V0_1";

export const EXECUTION_REPLAY = Object.freeze({
  TRANSCRIPT_MATCH: "TRANSCRIPT_MATCH",
  RE_EXECUTED_MATCH: "RE_EXECUTED_MATCH",
  MISMATCH: "MISMATCH",
  NOT_REPLAYABLE: "NOT_REPLAYABLE",
  // EXECUTION_ATTESTED is not ATTESTED: the statement itself did not verify
  // (CLI exit 14).
  STATEMENT_NOT_ATTESTED: "STATEMENT_NOT_ATTESTED",
});

export const DETERMINISM = Object.freeze({ DETERMINISTIC: "DETERMINISTIC", RECORDED: "RECORDED", NON_REPLAYABLE: "NON_REPLAYABLE" });

// Transcript checks, in order.
export const TRANSCRIPT_CHECK = Object.freeze({
  AEP_HASH: "TRANSCRIPT_AEP_HASH",
  STATEMENT_HASH: "TRANSCRIPT_STATEMENT_HASH",
  TRANSCRIPT_HASH: "TRANSCRIPT_HASH",
  TOOL: "TOOL",
  ARGUMENTS_HASH: "ARGUMENTS_HASH",
  RESULT_HASH: "RESULT_HASH",
});
export const CHECK = Object.freeze({ MATCH: "MATCH", MISMATCH: "MISMATCH", NOT_COMMITTED: "NOT_COMMITTED" });

export const EXECUTION_REASON = Object.freeze({
  NOTHING_EXECUTED: "NOTHING_EXECUTED",
  TRANSCRIPT_NOT_SUPPLIED: "TRANSCRIPT_NOT_SUPPLIED",
  TRANSCRIPT_MALFORMED: "TRANSCRIPT_MALFORMED",
  CONNECTOR_NOT_REPLAYABLE: "CONNECTOR_NOT_REPLAYABLE",
  CALL_WITHHELD: "CALL_WITHHELD",
  RESULT_NOT_RECORDED: "RESULT_NOT_RECORDED",
  CONNECTOR_NOT_DETERMINISTIC: "CONNECTOR_NOT_DETERMINISTIC",
  CONNECTOR_DIGEST_MISMATCH: "CONNECTOR_DIGEST_MISMATCH",
  FIXTURE_DIGEST_MISMATCH: "FIXTURE_DIGEST_MISMATCH",
  RE_EXECUTION_FAILED: "RE_EXECUTION_FAILED",
  RE_EXECUTION_RESULT_MISMATCH: "RE_EXECUTION_RESULT_MISMATCH",
});

const HEX64 = /^[0-9a-f]{64}$/;
const BASE64URL = /^[A-Za-z0-9_-]*$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const nonEmpty = (v) => typeof v === "string" && v !== "";
const exactly = (o, required, optional = []) => isObject(o) && required.every((k) => own(o, k)) && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));

// transcriptInvalidFields lists what is wrong with a transcript (sorted), or
// [] when it is well formed.
export function transcriptInvalidFields(t) {
  if (!isObject(t)) return ["transcript"];
  const fields = [];
  const allowed = ["aep_hash", "connector", "fixtures", "request", "response", "schema_version", "statement_hash"];
  for (const k of Object.keys(t)) if (!allowed.includes(k)) fields.push(`transcript.${k}`);
  for (const k of allowed) if (k !== "fixtures" && !own(t, k)) fields.push(`transcript.${k}`);
  if (own(t, "schema_version") && t.schema_version !== EXECUTION_TRANSCRIPT_SCHEMA_VERSION) fields.push("transcript.schema_version");
  for (const k of ["aep_hash", "statement_hash"]) if (own(t, k) && !(typeof t[k] === "string" && HEX64.test(t[k]))) fields.push(`transcript.${k}`);
  if (own(t, "connector")) {
    const c = t.connector;
    if (!exactly(c, ["code_digest", "connector_id", "determinism", "version"]) || !(typeof c.code_digest === "string" && HEX64.test(c.code_digest))
      || !nonEmpty(c.connector_id) || !Object.values(DETERMINISM).includes(c.determinism) || !nonEmpty(c.version)) {
      fields.push("transcript.connector");
    }
  }
  if (own(t, "request")) {
    const r = t.request;
    if (!exactly(r, ["arguments", "server_id", "tool_name"]) || !isObject(r.arguments) || !nonEmpty(r.server_id) || !nonEmpty(r.tool_name)) fields.push("transcript.request");
  }
  if (own(t, "response") && !isObject(t.response)) fields.push("transcript.response");
  if (own(t, "fixtures")) {
    const deterministic = isObject(t.connector) && t.connector.determinism === DETERMINISM.DETERMINISTIC;
    if (!deterministic || !isObject(t.fixtures) || !Object.entries(t.fixtures).every(([k, v]) => HEX64.test(k) && typeof v === "string" && BASE64URL.test(v))) {
      fields.push("transcript.fixtures");
    }
  }
  return [...new Set(fields)].sort();
}

// transcriptHash is D("INTENTRAX_REPLAY_TRANSCRIPT_V0_1", transcript minus
// "statement_hash"), JCS-ANY (the arguments and response are verbatim).
export function transcriptHash(t) {
  const rest = {};
  for (const [k, v] of Object.entries(t)) if (k !== "statement_hash") rest[k] = v;
  return digest(DOMAIN_REPLAY_TRANSCRIPT, rest, PROFILE_ANY);
}

// replayExecution checks a replay transcript against the record's attested
// execution.
//   record: {tenantID, aepHash, executionId, registryEntryId} (verified)
//   admission: the sealed admission_binding (null when none)
//   transcript: the transcript (parsed JSON), or null when none was kept
//   inputs: assessExecutionAttested inputs (statements in `attachments`,
//     executorKeys, directories, pinnedDirectoryHeads, directoryKeys,
//     openings, opened) plus, optionally,
//     connector: {code_digest, run({arguments, readFixture}) -> result}
//       run must be pure and synchronous: it gets a copy of the recorded
//       arguments and readFixture(sha256Hex) -> Buffer | null, and returns
//       the JSON-RPC result object.
// Returns an intentrax.replay.execution_report/0.1 object.
export function replayExecution(record, admission, transcript, inputs = {}) {
  const attested = assessExecutionAttested(record, admission, inputs);
  const report = (result, extra = {}) => ({
    schema_version: EXECUTION_REPORT_SCHEMA_VERSION,
    aep_hash: record.aepHash,
    result,
    execution_attested: { result: attested.result, reasons: attested.reasons },
    ...extra,
  });
  if (attested.result !== "ATTESTED") return report(EXECUTION_REPLAY.STATEMENT_NOT_ATTESTED);
  if (!attested.execution) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { reason: EXECUTION_REASON.NOTHING_EXECUTED });
  const statementHash = attested.execution.envelope_hash;
  const statement = terminalPayload(inputs.attachments ?? [], statementHash);
  const base = { statement_hash: statementHash };
  if (transcript === null || transcript === undefined) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { ...base, reason: EXECUTION_REASON.TRANSCRIPT_NOT_SUPPLIED });
  const invalid = transcriptInvalidFields(transcript);
  if (invalid.length > 0) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { ...base, reason: EXECUTION_REASON.TRANSCRIPT_MALFORMED, invalid_fields: invalid });
  const connector = transcript.connector;
  const withConnector = { ...base, connector };
  if (connector.determinism === DETERMINISM.NON_REPLAYABLE) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { ...withConnector, reason: EXECUTION_REASON.CONNECTOR_NOT_REPLAYABLE });
  const call = statementCall(statement, inputs.openings ?? []);
  if (call === null) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { ...withConnector, reason: EXECUTION_REASON.CALL_WITHHELD });
  if (!own(statement.outcome, "result_hash")) return report(EXECUTION_REPLAY.NOT_REPLAYABLE, { ...withConnector, reason: EXECUTION_REASON.RESULT_NOT_RECORDED });

  // §4.3 steps 2 and 3.
  const checks = [];
  const add = (check, ok) => checks.push({ check, result: ok ? CHECK.MATCH : CHECK.MISMATCH });
  add(TRANSCRIPT_CHECK.AEP_HASH, transcript.aep_hash === record.aepHash);
  add(TRANSCRIPT_CHECK.STATEMENT_HASH, transcript.statement_hash === statementHash);
  if (own(statement.outcome, "transcript_hash")) add(TRANSCRIPT_CHECK.TRANSCRIPT_HASH, transcriptHash(transcript) === statement.outcome.transcript_hash);
  else checks.push({ check: TRANSCRIPT_CHECK.TRANSCRIPT_HASH, result: CHECK.NOT_COMMITTED });
  add(TRANSCRIPT_CHECK.TOOL, transcript.request.tool_name === call.tool_name && transcript.request.server_id === call.server_id);
  let args = null;
  try {
    args = argumentsHash(transcript.request.arguments);
  } catch {
    args = null;
  }
  add(TRANSCRIPT_CHECK.ARGUMENTS_HASH, args === call.arguments_hash);
  add(TRANSCRIPT_CHECK.RESULT_HASH, resultHash(transcript.response) === statement.outcome.result_hash);
  const failed = checks.find((c) => c.result === CHECK.MISMATCH);
  if (failed) return report(EXECUTION_REPLAY.MISMATCH, { ...withConnector, reason: failed.check, checks });
  if (inputs.connector === undefined || inputs.connector === null) return report(EXECUTION_REPLAY.TRANSCRIPT_MATCH, { ...withConnector, checks });

  // §4.3 step 4: re-execution.
  const reExecuted = (result, reason) => report(result, { ...withConnector, checks, re_execution: reason ? { result, reason } : { result } });
  if (connector.determinism !== DETERMINISM.DETERMINISTIC) return reExecuted(EXECUTION_REPLAY.NOT_REPLAYABLE, EXECUTION_REASON.CONNECTOR_NOT_DETERMINISTIC);
  if (inputs.connector.code_digest !== connector.code_digest) return reExecuted(EXECUTION_REPLAY.NOT_REPLAYABLE, EXECUTION_REASON.CONNECTOR_DIGEST_MISMATCH);
  const fixtures = new Map();
  for (const [hex, encoded] of Object.entries(transcript.fixtures ?? {})) {
    const bytes = Buffer.from(encoded, "base64url");
    if (createHash("sha256").update(bytes).digest("hex") !== hex) return reExecuted(EXECUTION_REPLAY.MISMATCH, EXECUTION_REASON.FIXTURE_DIGEST_MISMATCH);
    fixtures.set(hex, bytes);
  }
  let produced;
  try {
    produced = inputs.connector.run({
      arguments: structuredClone(transcript.request.arguments),
      readFixture: (hex) => (fixtures.has(hex) ? Buffer.from(fixtures.get(hex)) : null),
    });
  } catch {
    return reExecuted(EXECUTION_REPLAY.NOT_REPLAYABLE, EXECUTION_REASON.RE_EXECUTION_FAILED);
  }
  // run must be synchronous: a promise is not a result (it would hash as {}).
  if (produced !== null && typeof produced === "object" && typeof produced.then === "function") {
    return reExecuted(EXECUTION_REPLAY.NOT_REPLAYABLE, EXECUTION_REASON.RE_EXECUTION_FAILED);
  }
  let producedHash = null;
  try {
    producedHash = resultHash(produced);
  } catch {
    producedHash = null;
  }
  return producedHash === statement.outcome.result_hash
    ? reExecuted(EXECUTION_REPLAY.RE_EXECUTED_MATCH)
    : reExecuted(EXECUTION_REPLAY.MISMATCH, EXECUTION_REASON.RE_EXECUTION_RESULT_MISMATCH);
}

// terminalPayload: the payload of the attested terminal statement.
function terminalPayload(attachments, envelopeHash) {
  for (const raw of attachments) {
    try {
      const env = parseEnvelope(typeof raw === "string" || raw instanceof Uint8Array ? raw : JSON.stringify(raw));
      if (env.envelopeHash === envelopeHash) return env.payload;
    } catch {
      // not this one
    }
  }
  throw new Error("attested execution statement not among the attachments");
}

// statementCall: the call the statement signed, inline or opened from
// call_commitment, or null when withheld.
function statementCall(p, openings) {
  if (own(p, "call")) return p.call;
  for (const o of openings) {
    if (o.commitment !== p.call_commitment) continue;
    try {
      verifyCommitment(o.commitment, o.opening);
    } catch {
      continue;
    }
    const opening = typeof o.opening === "string" ? JSON.parse(o.opening) : o.opening;
    if (opening.field === "call" && isObject(opening.value)) return opening.value;
  }
  return null;
}
