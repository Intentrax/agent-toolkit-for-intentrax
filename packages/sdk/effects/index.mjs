// EFFECT_OBSERVED and EFFECT_CONFIRMED for production effect evidence
// (docs/architecture/specs/07-effect-evidence.md §6.2 and §8, approved
// 2026-11-28 with every recommended answer, F-1…F-5).
//
// The Intentrax effect verifier reads the downstream system with its own
// read-only credential and signs intentrax.effect_evidence/0.1 envelopes
// with an EFFECT_VERIFIER key. The envelopes travel as proof-export
// attachments; the source response, the arguments, the effect definition and
// the credential declaration travel as tenant-private disclosures.
//
// - Authenticity first. Every attachment that names the record is checked
//   (shape, record, signature, purpose, key window) before any outcome. A
//   forged attachment can lower the result, never produce CONTRADICTED or
//   CONFIRMED.
// - Recomputation. With the definition (by hash), the admitted arguments
//   (by arguments_hash) and the source response (by source_response_hash),
//   every candidate is recomputed with the declarative evaluator below, and
//   the signed members must agree. No connector code runs.
// - Withheld inputs (F-3). The signed result is reported as ATTESTED,
//   labelled EFFECT_ATTESTED_NOT_RECOMPUTED. requireRecompute turns that
//   into INSUFFICIENT_EVIDENCE (EFFECT_RECOMPUTATION_REQUIRED).
// - The latest read never silently wins: CONFIRMED and CONTRADICTED among
//   the candidates is CONTRADICTED (CONFLICTING_OBSERVATIONS).
//
// Library only. verify-proof wires it in an SDK release. Port-for-port with
// the Go verifier (engine/internal/verificationinfra/offlineproof/effects.go);
// both replay docs/architecture/specs/vectors/07-effect-evidence-cases.json.

import { PROFILE_ANY, PROFILE_INT, PURPOSE, digest, parseEnvelope, parseJson, parseTime, pinnedKeys, serialize, validHash, verifyCommitment, verifyEnvelope } from "../envelope/index.mjs";
import { argumentsHash as hashArguments } from "../preapproval/disclosures.mjs";
import { ASSURANCE_LIMITATION_TEXT, deriveAssuranceVerdict } from "../index.js";

export const EFFECT_EVIDENCE_PAYLOAD_TYPE = "intentrax.effect_evidence/0.1";
export const EFFECT_DEFINITION_SCHEMA_VERSION = "intentrax.effect_definition/0.1";
export const EFFECT_CREDENTIAL_SCHEMA_VERSION = "intentrax.effect_credential/0.1";
export const EXECUTION_STATEMENT_PAYLOAD_TYPE = "intentrax.execution_statement/0.1";
export const DOMAIN_EFFECT_DEFINITION = "INTENTRAX_EFFECT_DEFINITION_V0_1";
export const DOMAIN_EFFECT_STATE = "INTENTRAX_EFFECT_STATE_V0_1";
export const DOMAIN_SOURCE_RESPONSE = "INTENTRAX_SOURCE_RESPONSE_V0_1";
export const DOMAIN_CREDENTIAL_DECLARATION = "INTENTRAX_CREDENTIAL_DECLARATION_V0_1";
export const DIMENSION_OBSERVED = "EFFECT_OBSERVED";
export const DIMENSION_CONFIRMED = "EFFECT_CONFIRMED";

// EFFECT_EVIDENCE_INVALID:<detail> (both rows FAILED).
export const EVIDENCE_INVALID = Object.freeze({
  MALFORMED: "MALFORMED",
  TENANT_MISMATCH: "TENANT_MISMATCH",
  RECORD_MISMATCH: "RECORD_MISMATCH",
  TIME_INVALID: "EVIDENCE_TIME_INVALID",
  SIGNATURE_INVALID: "SIGNATURE_INVALID",
  SIGNER_KEY_MISMATCH: "SIGNER_KEY_MISMATCH",
  SIGNER_PURPOSE_MISMATCH: "SIGNER_PURPOSE_MISMATCH",
  KEY_NOT_VALID_AT_SIGNING_TIME: "KEY_NOT_VALID_AT_SIGNING_TIME",
  STATEMENT_MISMATCH: "STATEMENT_MISMATCH",
  DEFINITION_INVALID: "DEFINITION_INVALID",
});
const I = EVIDENCE_INVALID;

// Members compared between the signed evidence and the recomputation, in
// report order (SIGNED_EVIDENCE_DISAGREES_WITH_RECOMPUTATION:<member>@<id>).
export const COMPARED_MEMBERS = Object.freeze(["claimed_outcome", "target", "connector", "result", "observed_result", "expected_state_hash", "observed_state_hash", "source_authentication", "attribution", "freshness", "transaction_id_commitment", "credential_declaration"]);
// Inputs whose absence leaves a candidate attested, in report order.
const WITHHELD_ORDER = ["EFFECT_DEFINITION", "ARGUMENTS", "SOURCE_RESPONSE", "SOURCE_RECEIPT"];

export const LIMITATION = Object.freeze({
  COVERAGE_PARTIAL: "COVERAGE_PARTIAL",
  SOURCE_RESPONSE_NOT_THIRD_PARTY_SIGNED: "SOURCE_RESPONSE_NOT_THIRD_PARTY_SIGNED",
  EFFECT_NOT_ATTRIBUTED_TO_THIS_EXECUTION: "EFFECT_NOT_ATTRIBUTED_TO_THIS_EXECUTION",
  EFFECT_ATTESTED_NOT_RECOMPUTED: "EFFECT_ATTESTED_NOT_RECOMPUTED",
  READ_ONLY_CREDENTIAL_TENANT_ASSERTED: "READ_ONLY_CREDENTIAL_TENANT_ASSERTED",
  EFFECT_NOT_VERIFIED: "EFFECT_NOT_VERIFIED",
});
const L = LIMITATION;

// Same wording as the Go verifier (offlineproof LimitationText).
export const EFFECT_LIMITATION_TEXT = Object.freeze({
  COVERAGE_PARTIAL: "Only the effect definition's declared coverage boundary was observed (coverage_boundary in the evidence). Nothing outside it is shown.",
  SOURCE_RESPONSE_NOT_THIRD_PARTY_SIGNED: "The source did not sign its response. The Intentrax effect verifier read it over an authenticated channel with its own read-only credential and attests it; it cannot be re-verified from the source itself.",
  EFFECT_NOT_ATTRIBUTED_TO_THIS_EXECUTION: "The observed state matches, but nothing in the source response links it to this execution; it may pre-date the action.",
  EFFECT_ATTESTED_NOT_RECOMPUTED: "The effect result is the Intentrax effect verifier's signed statement. This verifier did not have the source response, so it did not recompute the result.",
  READ_ONLY_CREDENTIAL_TENANT_ASSERTED: "The effect verifier's read credential is read-only on the tenant's word; the provider did not enforce its scopes.",
});

const OUTCOMES = new Set(["APPLIED", "NOT_APPLIED", "PENDING"]);
const OUTCOME_SOURCES = new Set(["EXECUTION_STATEMENT", "ADMISSION"]);
const RETRIEVAL_METHODS = new Set(["INTENTRAX_PULL", "AGENT_SUPPLIED", "PROVIDER_EVENT"]);
const SOURCE_AUTH = new Set(["SIGNED_RECEIPT", "SIGNED_RECEIPT_MISMATCH", "CHANNEL_AUTHENTICATED", "NONE"]);
const ATTRIBUTIONS = new Set(["CORRELATED", "NOT_FOUND", "NOT_ASSESSED"]);
const FINALITIES = new Set(["FINAL", "PENDING", "UNKNOWN"]);
const RESULTS = new Set(["CONFIRMED", "CONTRADICTED", "PENDING", "INSUFFICIENT_EVIDENCE"]);
const OBSERVED_RESULTS = new Set(["OBSERVED", "INSUFFICIENT_EVIDENCE"]);
const READ_ONLY_BASES = new Set(["PROVIDER_ENFORCED_SCOPES", "TENANT_ASSERTED"]);
const STATUS_OUTCOME = Object.freeze({ COMPLETED: "APPLIED", TOOL_ERROR: "NOT_APPLIED", IN_PROGRESS: "PENDING" });
// Reasons only the issuer can see (its probe request, the executor's
// credential). A signed one is adopted: it can only lower the result.
const RETRIEVAL_NOT_INDEPENDENT = "RETRIEVAL_NOT_INDEPENDENT_OF_EXECUTOR";
const PROBE_NOT_TARGETED = "PROBE_DOES_NOT_TARGET_CLAIMED_EFFECT";

const EVIDENCE_ID = /^evd_[0-9A-HJKMNP-TV-Z]{26}$/;
const ARRAY_INDEX = /^(0|[1-9][0-9]*)$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const nonEmpty = (v) => typeof v === "string" && v !== "";
const members = (o, required, optional = []) => isObject(o) && required.every((k) => own(o, k)) && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));
const byHash = (a, b) => (a.envelopeHash < b.envelopeHash ? -1 : a.envelopeHash > b.envelopeHash ? 1 : 0);
const canon = (v) => serialize(v, PROFILE_ANY);
const same = (a, b) => {
  try {
    return canon(a) === canon(b);
  } catch {
    return false;
  }
};

// ---------------------------------------------------------------- digests

export const effectDefinitionHash = (definition) => digest(DOMAIN_EFFECT_DEFINITION, definition, PROFILE_INT);
export const credentialDeclarationHash = (declaration) => digest(DOMAIN_CREDENTIAL_DECLARATION, declaration, PROFILE_INT);
// source_response_hash covers the body (JCS-ANY: provider amounts may be
// floats) and the HTTP status, never a receipt.
export const sourceResponseHash = (body, status) => digest(DOMAIN_SOURCE_RESPONSE, { body, status }, PROFILE_ANY);
export const effectStateHash = (state) => digest(DOMAIN_EFFECT_STATE, { state }, PROFILE_ANY);

// ---------------------------------------------------------------- pointers

// pointerTokens parses an RFC 6901 pointer; null when invalid.
function pointerTokens(pointer) {
  if (typeof pointer !== "string" || !pointer.startsWith("/") || /~(?![01])/.test(pointer)) return null;
  return pointer.slice(1).split("/").map((t) => t.replaceAll("~1", "/").replaceAll("~0", "~"));
}

function resolve(document, tokens) {
  let current = document;
  for (const token of tokens) {
    if (isObject(current)) {
      if (!own(current, token)) return { found: false };
      current = current[token];
    } else if (Array.isArray(current)) {
      if (!ARRAY_INDEX.test(token) || Number(token) >= current.length) return { found: false };
      current = current[Number(token)];
    } else {
      return { found: false };
    }
  }
  return { found: true, value: current };
}

// resolveAll follows "*" over every element of an array; {ok:false} when a
// path does not resolve or "*" meets anything but an array.
function resolveAll(document, tokens) {
  if (tokens.length === 0) return { ok: true, values: [document] };
  const [token, ...rest] = tokens;
  if (token === "*") {
    if (!Array.isArray(document)) return { ok: false };
    const values = [];
    for (const element of document) {
      const r = resolveAll(element, rest);
      if (!r.ok) return r;
      values.push(...r.values);
    }
    return { ok: true, values };
  }
  const step = resolve(document, [token]);
  return step.found ? resolveAll(step.value, rest) : { ok: false };
}

// ---------------------------------------------------------------- definitions

const ROOTS = { input: ["arguments", "record"], response: ["response"], observed: ["response", "selected"] };

function validPointer(pointer, roots, { star = false, relative = false } = {}) {
  const tokens = pointerTokens(pointer);
  if (tokens === null) return false;
  if (!star && tokens.includes("*")) return false;
  if (relative) return true;
  return tokens.length >= 1 && roots.includes(tokens[0]);
}

// A template is a JSON value whose strings starting with "/" are pointers.
function validTemplate(t, roots) {
  if (typeof t === "string") return !t.startsWith("/") || validPointer(t, roots);
  if (Array.isArray(t)) return t.every((v) => validTemplate(v, roots));
  if (isObject(t)) return Object.values(t).every((v) => validTemplate(v, roots));
  return t === null || typeof t === "boolean" || Number.isSafeInteger(t);
}

// evalTemplate: a pointer that does not resolve fails the template
// (missingAsNull false) or reads as null (missingAsNull true).
function evalTemplate(t, ctx, missingAsNull) {
  if (typeof t === "string" && t.startsWith("/")) {
    const r = resolve(ctx, pointerTokens(t));
    if (r.found) return { ok: true, value: r.value };
    return missingAsNull ? { ok: true, value: null } : { ok: false };
  }
  if (Array.isArray(t)) {
    const out = [];
    for (const v of t) {
      const r = evalTemplate(v, ctx, missingAsNull);
      if (!r.ok) return r;
      out.push(r.value);
    }
    return { ok: true, value: out };
  }
  if (isObject(t)) {
    const out = {};
    for (const [k, v] of Object.entries(t)) {
      const r = evalTemplate(v, ctx, missingAsNull);
      if (!r.ok) return r;
      out[k] = r.value;
    }
    return { ok: true, value: out };
  }
  return { ok: true, value: t };
}

const pairs = (list, leftOk, rightOk) => Array.isArray(list) && list.length > 0 && list.every((p) => Array.isArray(p) && p.length === 2 && leftOk(p[0]) && rightOk(p[1]));

// decodeEffectDefinition checks intentrax.effect_definition/0.1 (spec 07 §4):
// pointers over {arguments, record, response, selected}, "*" only on the
// left of bound pairs, equality only. expected and probe read only the
// admitted arguments and the record, never the response. Throws when invalid.
export function decodeEffectDefinition(d) {
  const bad = (why) => {
    throw new Error(`effect definition invalid: ${why}`);
  };
  const required = ["attribution", "bound", "connector_id", "connector_version", "consistency_model", "coverage_boundary", "expected", "finality", "max_age_seconds", "observed", "operation", "probe", "schema_version", "source_operation", "target_system"];
  if (!members(d, required, ["select"]) || d.schema_version !== EFFECT_DEFINITION_SCHEMA_VERSION) bad("members");
  for (const k of ["connector_id", "connector_version", "consistency_model", "coverage_boundary", "source_operation", "target_system"]) if (!nonEmpty(d[k])) bad(k);
  if (!members(d.operation, ["server_id", "tool_name"]) || !nonEmpty(d.operation.server_id) || !nonEmpty(d.operation.tool_name)) bad("operation");
  if (!members(d.probe, ["query"]) || !isObject(d.probe.query) || !validTemplate(d.probe.query, ROOTS.input)) bad("probe");
  if (!members(d.bound, ["all_equal"]) || !pairs(d.bound.all_equal, (l) => validPointer(l, ROOTS.response, { star: true }), (r) => validPointer(r, ROOTS.input))) bad("bound");
  const selected = own(d, "select");
  if (selected) {
    if (!members(d.select, ["from", "where_equal"]) || !validPointer(d.select.from, ROOTS.response)) bad("select");
    if (!pairs(d.select.where_equal, (l) => validPointer(l, [], { relative: true }), (r) => validPointer(r, ROOTS.input))) bad("select");
  }
  const observedRoots = selected ? ROOTS.observed : ROOTS.response;
  if (!members(d.expected, ["APPLIED", "NOT_APPLIED"])) bad("expected");
  for (const k of ["APPLIED", "NOT_APPLIED"]) if (d.expected[k] !== null && (!isObject(d.expected[k]) || !validTemplate(d.expected[k], ROOTS.input))) bad("expected");
  if (!isObject(d.observed) || !validTemplate(d.observed, observedRoots)) bad("observed");
  if (!members(d.finality, ["field", "final_values"]) || !validPointer(d.finality.field, observedRoots) || !Array.isArray(d.finality.final_values) || d.finality.final_values.length === 0 || !d.finality.final_values.every(nonEmpty)) bad("finality");
  if (!members(d.attribution, ["transaction_id"]) || !validPointer(d.attribution.transaction_id, observedRoots)) bad("attribution");
  if (!Number.isSafeInteger(d.max_age_seconds) || d.max_age_seconds < 0) bad("max_age_seconds");
  return d;
}

function isBound(def, ctx) {
  for (const [left, right] of def.bound.all_equal) {
    const r = resolve(ctx, pointerTokens(right));
    if (!r.found) return false;
    const l = resolveAll(ctx, pointerTokens(left));
    if (!l.ok || !l.values.every((v) => same(v, r.value))) return false;
  }
  return true;
}

// selectOne: the one element of select.from whose where_equal pairs hold.
// None selects null; more than one is ambiguous (not bound).
function selectOne(def, ctx) {
  if (!own(def, "select")) return { ok: true };
  const from = resolve(ctx, pointerTokens(def.select.from));
  if (!from.found || !Array.isArray(from.value)) return { ok: false };
  const rights = [];
  for (const [, right] of def.select.where_equal) {
    const r = resolve(ctx, pointerTokens(right));
    if (!r.found) return { ok: false };
    rights.push(r.value);
  }
  const matches = from.value.filter((element) => def.select.where_equal.every(([left], i) => {
    const v = resolve(element, pointerTokens(left));
    return v.found && same(v.value, rights[i]);
  }));
  if (matches.length > 1) return { ok: false };
  return { ok: true, selected: matches.length === 1 ? matches[0] : null };
}

// ---------------------------------------------------------------- evidence

// decodeEvidence checks the payload of spec 07 §5. Throws with a detail.
export function decodeEvidence(p) {
  const bad = () => {
    throw Object.assign(new Error("effect evidence invalid: MALFORMED"), { detail: I.MALFORMED });
  };
  const required = ["attested_at", "attribution", "authoritative_source", "claimed_outcome", "claimed_outcome_source", "connector", "coverage_boundary", "credential_declaration_hash", "evidence_id", "freshness", "limitations", "observed_at", "observed_result", "reasons", "record", "result", "retrieval_method", "retrieval_principal_ref", "schema_version", "source_authentication", "source_reachable", "target_system", "tenant_id"];
  const optional = ["execution_statement_hash", "expected_state_hash", "observed_state_hash", "source_response_hash", "transaction_id_commitment"];
  if (!members(p, required, optional) || p.schema_version !== EFFECT_EVIDENCE_PAYLOAD_TYPE) bad();
  if (!EVIDENCE_ID.test(p.evidence_id ?? "") || !nonEmpty(p.tenant_id)) bad();
  if (!members(p.record, ["aep_hash", "execution_id", "registry_entry_id"]) || !validHash(p.record.aep_hash) || !nonEmpty(p.record.execution_id) || !nonEmpty(p.record.registry_entry_id)) bad();
  if (!OUTCOMES.has(p.claimed_outcome) || !OUTCOME_SOURCES.has(p.claimed_outcome_source)) bad();
  if ((p.claimed_outcome_source === "EXECUTION_STATEMENT") !== own(p, "execution_statement_hash")) bad();
  if (!members(p.connector, ["connector_id", "connector_version", "effect_definition_hash"]) || !nonEmpty(p.connector.connector_id) || !nonEmpty(p.connector.connector_version) || !validHash(p.connector.effect_definition_hash)) bad();
  for (const k of ["target_system", "authoritative_source", "retrieval_principal_ref", "coverage_boundary", "observed_at", "attested_at"]) if (!nonEmpty(p[k])) bad();
  if (!RETRIEVAL_METHODS.has(p.retrieval_method) || !validHash(p.credential_declaration_hash) || typeof p.source_reachable !== "boolean") bad();
  if (!p.source_reachable && own(p, "source_response_hash")) bad();
  for (const k of optional) if (own(p, k) && !validHash(p[k])) bad();
  if (!SOURCE_AUTH.has(p.source_authentication) || !ATTRIBUTIONS.has(p.attribution)) bad();
  const f = p.freshness;
  if (!members(f, ["consistency_model", "finality", "max_age_seconds", "operation_status"]) || !nonEmpty(f.consistency_model) || !FINALITIES.has(f.finality)
    || !Number.isSafeInteger(f.max_age_seconds) || f.max_age_seconds < 0 || !(f.operation_status === null || typeof f.operation_status === "string")) bad();
  if (!RESULTS.has(p.result) || !OBSERVED_RESULTS.has(p.observed_result)) bad();
  for (const k of ["reasons", "limitations"]) if (!Array.isArray(p[k]) || !p[k].every(nonEmpty)) bad();
  return p;
}

function decodeCredential(c) {
  const required = ["credential_ref_commitment", "excluded_principal_refs", "principal_ref", "read_only_basis", "schema_version", "scopes", "target_system", "tenant_id", "verified_at"];
  if (!members(c, required) || c.schema_version !== EFFECT_CREDENTIAL_SCHEMA_VERSION) return null;
  if (!validHash(c.credential_ref_commitment) || !Array.isArray(c.excluded_principal_refs) || !c.excluded_principal_refs.every(validHash)) return null;
  if (!nonEmpty(c.principal_ref) || !READ_ONLY_BASES.has(c.read_only_basis) || !Array.isArray(c.scopes) || !c.scopes.every(nonEmpty)) return null;
  if (!nonEmpty(c.target_system) || !nonEmpty(c.tenant_id) || !nonEmpty(c.verified_at)) return null;
  return c;
}

// effectKeyResolver pins evidence signers against a published key set: every
// trust-bearing key of a 1.2 set with its own purpose (so an AEP_RECORD or
// executor key that signs evidence is SIGNER_PURPOSE_MISMATCH), and the keys
// of a 1.1/1.0 set as AEP_RECORD. Null without a key set.
export function effectKeyResolver(keySet) {
  if (!isObject(keySet) || !Array.isArray(keySet.keys)) return null;
  const v12 = keySet.schema_version === "intentrax.trust.published_key_set/1.2";
  const keys = [];
  for (const key of keySet.keys) {
    if (!isObject(key) || key.trust_bearing !== true) continue;
    const pinned = { keyId: key.key_id, keyVersion: key.key_version, publicKeyHex: key.public_key_material, purpose: v12 ? key.purpose : PURPOSE.AEP_RECORD, revocationReason: key.revocation_reason ?? "" };
    for (const [name, target] of [["valid_from", "validFrom"], ["valid_until", "validUntil"], ["revoked_at", "revokedAt"]]) {
      if (!nonEmpty(key[name])) continue;
      try {
        pinned[target] = parseTime(key[name]);
      } catch {
        // an invalid time fails the key-set parse; ignored here as in Go
      }
    }
    if (key.status === "REVOKED" && pinned.revokedAt === undefined) pinned.revocationReason = "KEY_COMPROMISE";
    keys.push(pinned);
  }
  return pinnedKeys(keys);
}

// ---------------------------------------------------------------- assessment

// effectDisclosures reads the three effect-evidence disclosure types from a
// proof export's `disclosures` (spec 07 §8): SOURCE_RESPONSE,
// EFFECT_DEFINITION and CREDENTIAL_DECLARATION. Each item must be exactly
// {type, <member>}; anything else is skipped (other types belong to
// preapproval/splitProofExport). The export is unsigned, so these documents
// can only lower an assessment: every one is hash-checked against the signed
// evidence before use.
const EFFECT_DISCLOSURES = Object.freeze({
  SOURCE_RESPONSE: ["source_response", "sourceResponses"],
  EFFECT_DEFINITION: ["effect_definition", "effectDefinitions"],
  CREDENTIAL_DECLARATION: ["credential_declaration", "credentialDeclarations"],
});
export function effectDisclosures(disclosures) {
  const out = { sourceResponses: [], effectDefinitions: [], credentialDeclarations: [] };
  if (!Array.isArray(disclosures)) return out;
  for (const item of disclosures) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const spec = Object.prototype.hasOwnProperty.call(EFFECT_DISCLOSURES, item.type) ? EFFECT_DISCLOSURES[item.type] : null;
    if (!spec) continue;
    const [member, target] = spec;
    if (!Object.prototype.hasOwnProperty.call(item, member) || Object.keys(item).length !== 2) continue;
    out[target].push(item[member]);
  }
  return out;
}

// checkEffectEvidence returns the EFFECT_OBSERVED and EFFECT_CONFIRMED rows
// for the effect-evidence attachments that name the record, or null when
// none does (the assessment then stays exactly as before).
//   record: {tenantID, aepHash, executionId, registryEntryId}
//   admission: the sealed admission_binding object, or null
//   inputs:
//     attachments: export attachments (raw JSON strings or parsed envelopes)
//     opened: {arguments_hash, server_id, tool_name} of the admitted call
//       (sealed in PLAINTEXT, opened from tool_commitment in COMMITTED), or null
//     arguments, sourceResponses, effectDefinitions, credentialDeclarations,
//     openings: disclosed documents (arguments and openings from
//       splitProofExport extras; the effect documents from effectDisclosures)
//     keys: effectKeyResolver(keySet), or null when no key set is pinned
//     requireRecompute: refuse attested results (--require-effect-recompute)
export function checkEffectEvidence(record, admission, inputs = {}) {
  const attachments = inputs.attachments ?? [];
  const bound = boundEvidence(record, attachments);
  if (bound.length === 0) return null;

  // Authenticity of every bound evidence first.
  let notAssessed = "";
  for (const e of [...bound].sort(byHash)) {
    const detail = e.invalid ?? recordMismatch(e.decoded, record);
    if (detail) return failed([`EFFECT_EVIDENCE_INVALID:${detail}`]);
    const auth = authenticate(e, inputs.keys ?? null);
    if (auth.invalid) return failed([`EFFECT_EVIDENCE_INVALID:${auth.invalid}`]);
    if (auth.notAssessed && notAssessed === "") notAssessed = auth.notAssessed;
    e.attested = auth.attested;
  }
  if (notAssessed !== "") return rows(row(DIMENSION_OBSERVED, "NOT_ASSESSED", null, [notAssessed], [L.EFFECT_NOT_VERIFIED]), row(DIMENSION_CONFIRMED, "NOT_ASSESSED", null, [notAssessed], [L.EFFECT_NOT_VERIFIED]));
  if (admission === null || admission === undefined) {
    return rows(row(DIMENSION_OBSERVED, "NOT_ASSESSED", null, ["NO_ADMISSION_BINDING"], [L.EFFECT_NOT_VERIFIED]), row(DIMENSION_CONFIRMED, "NOT_ASSESSED", null, ["NO_ADMISSION_BINDING"], [L.EFFECT_NOT_VERIFIED]));
  }
  if (admission.admission_status === "DENIED") {
    // Nothing was authorised to run. Authentic CONFIRMED evidence of the
    // admitted action is a contradiction (spec 07 §6.2 step 2).
    const despite = bound.some((e) => e.decoded.claimed_outcome === "APPLIED" && e.decoded.result === "CONFIRMED");
    const na = (dimension) => row(dimension, "NOT_APPLICABLE", null, ["ADMISSION_DENIED"], []);
    return rows(na(DIMENSION_OBSERVED), despite ? row(DIMENSION_CONFIRMED, "CONTRADICTED", "THIRD_PARTY_ATTESTED", ["EFFECT_DESPITE_DENIAL"], []) : na(DIMENSION_CONFIRMED));
  }

  // The latest execution (spec 07 §6.2 step 1).
  const statements = statementPool(record, attachments);
  const referenced = [...new Set(bound.filter((e) => e.decoded.claimed_outcome_source === "EXECUTION_STATEMENT").map((e) => e.decoded.execution_statement_hash))].sort();
  for (const hash of referenced) {
    const s = statements.get(hash);
    if (s && (s.minimal === null || s.minimal.tenantID !== record.tenantID)) return failed([`EFFECT_EVIDENCE_INVALID:${I.STATEMENT_MISMATCH}`]);
  }
  if (referenced.some((hash) => !statements.has(hash))) return insufficient("EXECUTION_STATEMENT_NOT_SUPPLIED");
  const executions = [...statements.values()].filter((s) => s.minimal !== null && s.minimal.tenantID === record.tenantID && s.minimal.status !== "REFUSED");
  let latest = null;
  if (executions.length > 0) {
    const top = Math.max(...executions.map((s) => s.minimal.sequence));
    const atTop = executions.filter((s) => s.minimal.sequence === top);
    if (atTop.length > 1) return insufficient("EXECUTION_STATEMENT_AMBIGUOUS");
    latest = atTop[0];
  }
  const candidates = bound
    .filter((e) => (latest === null ? e.decoded.claimed_outcome_source === "ADMISSION" : e.decoded.execution_statement_hash === latest.envelopeHash))
    .sort((a, b) => (a.attested < b.attested ? -1 : a.attested > b.attested ? 1 : byHash(a, b)));
  if (candidates.length === 0) return insufficient("NO_EFFECT_EVIDENCE_FOR_LATEST_EXECUTION");

  const ctx = recomputeContext(record, admission, latest, inputs);
  for (const c of candidates) {
    if (ctx.invalidDefinitions.has(c.decoded.connector.effect_definition_hash)) return failed([`EFFECT_EVIDENCE_INVALID:${I.DEFINITION_INVALID}`]);
  }
  const checked = candidates.map((c) => recheck(c, ctx));
  const broken = checked.find((c) => c.mismatches.length > 0);
  if (broken) return failed(broken.mismatches.map((m) => `SIGNED_EVIDENCE_DISAGREES_WITH_RECOMPUTATION:${m}@${broken.evidenceId}`));

  const newest = checked.at(-1);
  const allRecomputed = checked.every((c) => c.recomputed);
  const results = new Set(checked.map((c) => c.result));
  const conflict = results.has("CONFIRMED") && results.has("CONTRADICTED");
  const withheld = WITHHELD_ORDER.filter((w) => checked.some((c) => c.withheld.includes(w))).map((w) => `EFFECT_RECOMPUTATION_WITHHELD:${w}`);
  const limitations = [L.COVERAGE_PARTIAL, ...newest.limitations, ...(allRecomputed ? [] : [L.EFFECT_ATTESTED_NOT_RECOMPUTED]), ...(newest.tenantAsserted ? [L.READ_ONLY_CREDENTIAL_TENANT_ASSERTED] : [])];
  const observedProvenance = !newest.recomputed || newest.sourceAuthentication === "CHANNEL_AUTHENTICATED" ? "THIRD_PARTY_ATTESTED" : "SELF_REPORTED";
  let confirmedResult = conflict ? "CONTRADICTED" : newest.result;
  if (!allRecomputed && confirmedResult === "CONFIRMED") confirmedResult = "ATTESTED";
  const observed = row(DIMENSION_OBSERVED, newest.observedResult, observedProvenance, [...withheld, ...newest.reasons], limitations);
  const confirmed = row(DIMENSION_CONFIRMED, confirmedResult, allRecomputed ? "VERIFIER_COMPUTED" : "THIRD_PARTY_ATTESTED", [...(conflict ? ["CONFLICTING_OBSERVATIONS"] : []), ...withheld, ...newest.reasons], limitations);
  confirmed.observations = checked.map((c) => ({ evidence_id: c.evidenceId, observed_at: c.observedAt, attested_at: c.attestedAt, result: c.result, recomputed: c.recomputed, envelope_hash: c.envelopeHash }));
  if (inputs.requireRecompute === true && !allRecomputed) {
    for (const r of [observed, confirmed]) {
      if (["OBSERVED", "ATTESTED", "CONFIRMED"].includes(r.result)) {
        r.result = "INSUFFICIENT_EVIDENCE";
        r.reasons = ["EFFECT_RECOMPUTATION_REQUIRED", ...r.reasons];
      }
    }
  }
  return rows(observed, confirmed);
}

function row(dimension, result, provenance, reasons, limitations) {
  return { dimension, result, provenance, reasons, limitations: [...limitations] };
}
const rows = (observed, confirmed) => ({ observed, confirmed });
const failed = (reasons) => rows(row(DIMENSION_OBSERVED, "FAILED", null, reasons, [L.EFFECT_NOT_VERIFIED]), row(DIMENSION_CONFIRMED, "FAILED", null, reasons, [L.EFFECT_NOT_VERIFIED]));
const insufficient = (reason) => rows(row(DIMENSION_OBSERVED, "INSUFFICIENT_EVIDENCE", null, [reason], [L.EFFECT_NOT_VERIFIED]), row(DIMENSION_CONFIRMED, "INSUFFICIENT_EVIDENCE", null, [reason], [L.EFFECT_NOT_VERIFIED]));

const rawOf = (item) => (typeof item === "string" ? item : serialize(item, PROFILE_ANY));

// boundEvidence: effect-evidence attachments that name the record. One that
// does not parse still binds, as MALFORMED, when its payload names the
// record. The same envelope (payload and signature) attached twice counts once.
function boundEvidence(record, attachments) {
  const out = [];
  const seen = new Set();
  for (const item of attachments) {
    let raw;
    try {
      raw = rawOf(item);
    } catch {
      continue;
    }
    let envelope;
    try {
      envelope = parseEnvelope(raw);
    } catch {
      if (namesRecord(raw, record.aepHash)) out.push({ raw, envelopeHash: "", invalid: I.MALFORMED });
      continue;
    }
    if (envelope.payloadType !== EFFECT_EVIDENCE_PAYLOAD_TYPE || envelope.payload.record?.aep_hash !== record.aepHash) continue;
    const key = serialize({ payload: envelope.payload, payload_type: envelope.payloadType, signatures: [envelope.signature] }, PROFILE_ANY);
    if (seen.has(key)) continue;
    seen.add(key);
    const e = { raw, envelope, envelopeHash: envelope.envelopeHash };
    try {
      e.decoded = decodeEvidence(envelope.payload);
    } catch (err) {
      e.invalid = err.detail ?? I.MALFORMED;
    }
    out.push(e);
  }
  return out;
}

function namesRecord(raw, aepHash) {
  try {
    const v = parseJson(raw, PROFILE_ANY);
    return v?.payload_type === EFFECT_EVIDENCE_PAYLOAD_TYPE && v?.payload?.record?.aep_hash === aepHash;
  } catch {
    return false;
  }
}

function recordMismatch(p, record) {
  if (p.tenant_id !== record.tenantID) return I.TENANT_MISMATCH;
  if (p.record.execution_id !== record.executionId || p.record.registry_entry_id !== record.registryEntryId) return I.RECORD_MISMATCH;
  return "";
}

function authenticate(e, keys) {
  const want = { payloadType: EFFECT_EVIDENCE_PAYLOAD_TYPE, signingTimeField: "attested_at", purpose: PURPOSE.EFFECT_VERIFIER };
  let res;
  try {
    res = verifyEnvelope(e.raw, want, keys ?? { resolveKey: () => undefined });
  } catch {
    return { invalid: I.TIME_INVALID };
  }
  if (!res.integrityOk) return { invalid: I.SIGNATURE_INVALID };
  if (res.code === "SIGNER_NOT_PINNED") return { notAssessed: keys === null ? "NO_PINNED_KEY_SET" : "EFFECT_VERIFIER_KEY_NOT_PINNED" };
  if (res.code === "SIGNER_KEY_MISMATCH") return { invalid: I.SIGNER_KEY_MISMATCH };
  if (res.code === "SIGNER_PURPOSE_MISMATCH") return { invalid: I.SIGNER_PURPOSE_MISMATCH };
  const key = keys.resolveKey(e.envelope.signature.keyId, e.envelope.signature.keyVersion);
  if (key?.revocationReason === "KEY_COMPROMISE") return { notAssessed: "EFFECT_VERIFIER_KEY_REVOKED_COMPROMISED" };
  if (res.code === "SIGNER_KEY_REVOKED" || res.code === "SIGNER_KEY_NOT_VALID_AT_SIGNING_TIME") return { invalid: I.KEY_NOT_VALID_AT_SIGNING_TIME };
  if (!res.trusted) return { invalid: I.SIGNATURE_INVALID };
  return { attested: res.signedAt };
}

// statementPool: execution statements that name the record, by envelope
// hash. Their content is bound by the signed evidence that references them
// (execution_statement_hash), so their own signatures are EXECUTION_ATTESTED's
// business, not this check's. An unreferenced forged statement can only
// lower the result (no evidence references it).
function statementPool(record, attachments) {
  const pool = new Map();
  for (const item of attachments) {
    let envelope;
    try {
      envelope = parseEnvelope(rawOf(item));
    } catch {
      continue;
    }
    if (envelope.payloadType !== EXECUTION_STATEMENT_PAYLOAD_TYPE || envelope.payload.record?.aep_hash !== record.aepHash) continue;
    pool.set(envelope.envelopeHash, { envelopeHash: envelope.envelopeHash, minimal: minimalStatement(envelope.payload) });
  }
  return pool;
}

function minimalStatement(p) {
  if (!isObject(p) || !nonEmpty(p.tenant_id) || !Number.isSafeInteger(p.sequence) || p.sequence < 1) return null;
  if (!isObject(p.outcome) || !nonEmpty(p.outcome.status) || typeof p.ended_at !== "string" || !isObject(p.executor) || !nonEmpty(p.executor.executor_id)) return null;
  return { tenantID: p.tenant_id, sequence: p.sequence, status: p.outcome.status, endedAt: p.ended_at, executorID: p.executor.executor_id };
}

function recomputeContext(record, admission, latest, inputs) {
  const definitions = new Map();
  const invalidDefinitions = new Set();
  for (const d of inputs.effectDefinitions ?? []) {
    let hash;
    try {
      hash = effectDefinitionHash(d);
    } catch {
      continue; // not JCS-INT: no signed evidence can name it
    }
    try {
      definitions.set(hash, decodeEffectDefinition(d));
    } catch {
      invalidDefinitions.add(hash);
    }
  }
  const responses = new Map();
  for (const r of inputs.sourceResponses ?? []) {
    if (!members(r, ["body", "status"], ["receipt"]) || !Number.isSafeInteger(r.status)) continue;
    try {
      responses.set(sourceResponseHash(r.body, r.status), r);
    } catch {
      // not hashable
    }
  }
  const credentials = new Map();
  for (const c of inputs.credentialDeclarations ?? []) {
    try {
      credentials.set(credentialDeclarationHash(c), decodeCredential(c));
    } catch {
      // not JCS-INT
    }
  }
  const opened = inputs.opened ?? null;
  let args;
  if (opened !== null && validHash(opened.arguments_hash)) {
    for (const a of inputs.arguments ?? []) {
      try {
        if (hashArguments(a) === opened.arguments_hash) {
          args = a;
          break;
        }
      } catch {
        // not hashable
      }
    }
  }
  return {
    tenantID: record.tenantID,
    admission,
    opened,
    arguments: args,
    definitions,
    invalidDefinitions,
    responses,
    credentials,
    openings: inputs.openings ?? [],
    claimed: latest === null ? "APPLIED" : STATUS_OUTCOME[latest.minimal.status] ?? null,
    reference: latest === null ? admission.decided_at : latest.minimal.endedAt,
    executorID: latest === null ? null : latest.minimal.executorID,
  };
}

// recheck compares one candidate with what this verifier can recompute.
function recheck(c, ctx) {
  const ev = c.decoded;
  const def = ctx.definitions.get(ev.connector.effect_definition_hash);
  const withheld = [];
  if (!def) withheld.push("EFFECT_DEFINITION");
  if (ctx.arguments === undefined) withheld.push("ARGUMENTS");
  let response = null;
  if (own(ev, "source_response_hash")) {
    response = ctx.responses.get(ev.source_response_hash) ?? null;
    if (response === null) withheld.push("SOURCE_RESPONSE");
  }
  if (ev.source_authentication === "SIGNED_RECEIPT") withheld.push("SOURCE_RECEIPT");
  const mismatches = new Set();
  if (ev.claimed_outcome !== ctx.claimed) mismatches.add("claimed_outcome");
  if (def) {
    if (ev.target_system !== def.target_system || ev.authoritative_source !== `${def.target_system}:${def.source_operation}` || ev.coverage_boundary !== def.coverage_boundary) mismatches.add("target");
    const toolKnown = ctx.opened !== null && nonEmpty(ctx.opened.tool_name);
    if (ev.connector.connector_id !== def.connector_id || ev.connector.connector_version !== def.connector_version
      || (toolKnown && (def.operation.server_id !== ctx.opened.server_id || def.operation.tool_name !== ctx.opened.tool_name))) mismatches.add("connector");
  }
  let tenantAsserted = false;
  if (ctx.credentials.has(ev.credential_declaration_hash)) {
    const decl = ctx.credentials.get(ev.credential_declaration_hash);
    if (decl === null || decl.principal_ref !== ev.retrieval_principal_ref || decl.tenant_id !== ctx.tenantID || decl.target_system !== ev.target_system) mismatches.add("credential_declaration");
    else tenantAsserted = decl.read_only_basis === "TENANT_ASSERTED";
  }
  const base = { evidenceId: ev.evidence_id, observedAt: ev.observed_at, attestedAt: ev.attested_at, envelopeHash: c.envelopeHash, withheld, tenantAsserted };

  if (withheld.length > 0) {
    // Attested: the signed result stands, if it is consistent with what can
    // be checked without the withheld inputs.
    // The freshness limit is the definition's, or the signed one when the
    // definition is withheld.
    const pre = independentReasons(ev, ctx, def ? def.max_age_seconds : ev.freshness.max_age_seconds);
    if (!signedConsistent(ev) || (pre.length > 0 && (ev.result !== "INSUFFICIENT_EVIDENCE" || ev.observed_result !== "INSUFFICIENT_EVIDENCE"))) mismatches.add("result");
    if (def && (ev.freshness.consistency_model !== def.consistency_model || ev.freshness.max_age_seconds !== def.max_age_seconds)) mismatches.add("freshness");
    // The expected state needs no response: with the definition and the
    // admitted arguments it is recomputed and compared.
    if (def && ctx.arguments !== undefined && (own(ev, "expected_state_hash") ? ev.expected_state_hash : null) !== expectedStateHash(def, ctx)) mismatches.add("expected_state_hash");
    return {
      ...base, recomputed: false, mismatches: ordered(mismatches),
      result: ev.result, observedResult: ev.observed_result, reasons: [...ev.reasons], sourceAuthentication: ev.source_authentication,
      limitations: limitationsFor(ev.source_authentication, ev.result, ev.attribution),
    };
  }

  const re = assess(def, ctx, response, ev);
  const signedOr = (k) => (own(ev, k) ? ev[k] : null);
  if (ev.result !== re.result) mismatches.add("result");
  if (ev.observed_result !== re.observedResult) mismatches.add("observed_result");
  if (signedOr("expected_state_hash") !== re.expectedStateHash) mismatches.add("expected_state_hash");
  if (signedOr("observed_state_hash") !== re.observedStateHash) mismatches.add("observed_state_hash");
  if (ev.source_authentication !== re.sourceAuthentication) mismatches.add("source_authentication");
  if (ev.attribution !== re.attribution) mismatches.add("attribution");
  if (!same(ev.freshness, re.freshness)) mismatches.add("freshness");
  if (own(ev, "transaction_id_commitment")) {
    for (const o of ctx.openings) {
      if (o.commitment !== ev.transaction_id_commitment) continue;
      try {
        verifyCommitment(o.commitment, o.opening);
      } catch {
        continue; // an opening that does not reproduce the commitment opens nothing
      }
      if (o.opening.field !== "transaction_id" || o.opening.value !== re.transactionID) mismatches.add("transaction_id_commitment");
    }
  }
  return {
    ...base, recomputed: true, mismatches: ordered(mismatches),
    result: re.result, observedResult: re.observedResult, reasons: re.reasons, sourceAuthentication: re.sourceAuthentication, limitations: re.limitations,
  };
}

const ordered = (set) => COMPARED_MEMBERS.filter((m) => set.has(m));

function limitationsFor(sourceAuthentication, result, attribution) {
  const out = [];
  if (sourceAuthentication === "CHANNEL_AUTHENTICATED") out.push(L.SOURCE_RESPONSE_NOT_THIRD_PARTY_SIGNED);
  if (result === "CONFIRMED" && attribution !== "CORRELATED") out.push(L.EFFECT_NOT_ATTRIBUTED_TO_THIS_EXECUTION);
  return out;
}

// independentReasons: the §6.1 reasons that need no source response.
function independentReasons(ev, ctx, maxAge) {
  const reasons = [];
  if (ev.retrieval_method !== "INTENTRAX_PULL") reasons.push("AGENT_SUPPLIED_EVIDENCE");
  if (ev.reasons.includes(RETRIEVAL_NOT_INDEPENDENT) || (ctx.executorID !== null && ev.retrieval_principal_ref === ctx.executorID)) reasons.push(RETRIEVAL_NOT_INDEPENDENT);
  if (!ev.source_reachable) reasons.push("SOURCE_UNREACHABLE");
  if (ev.source_reachable && !own(ev, "source_response_hash")) reasons.push("OBSERVATION_MISSING");
  reasons.push(...timeReasons(ev.observed_at, ctx.reference, maxAge));
  return reasons;
}

function timeReasons(observedAt, reference, maxAge) {
  const out = [];
  let ref;
  let obs;
  try {
    ref = parseTime(reference);
  } catch {
    out.push("REFERENCE_TIME_INVALID");
  }
  try {
    obs = parseTime(observedAt);
  } catch {
    out.push("OBSERVATION_TIME_INVALID");
  }
  if (ref !== undefined && obs !== undefined) {
    const age = obs - ref;
    if (age < 0n) out.push("OBSERVATION_PREDATES_EXECUTION");
    else if (maxAge !== null && age > BigInt(maxAge) * 1_000_000_000n) out.push("OBSERVATION_STALE");
  }
  return out;
}

// signedConsistent: a signed result must follow from its own members
// (spec 07 §6.1), whether or not it can be recomputed.
function signedConsistent(ev) {
  const exp = own(ev, "expected_state_hash") ? ev.expected_state_hash : null;
  const obs = own(ev, "observed_state_hash") ? ev.observed_state_hash : null;
  const observed = ev.observed_result === "OBSERVED";
  const authenticated = ev.retrieval_method === "INTENTRAX_PULL" && ev.source_reachable && own(ev, "source_response_hash")
    && (ev.source_authentication === "CHANNEL_AUTHENTICATED" || ev.source_authentication === "SIGNED_RECEIPT");
  if (observed && !authenticated) return false;
  const final = ev.freshness.finality === "FINAL" && ev.claimed_outcome !== "PENDING";
  switch (ev.result) {
    case "CONFIRMED":
      return observed && ev.reasons.length === 0 && exp !== null && obs !== null && exp === obs && final;
    case "CONTRADICTED":
      return observed && exp !== null && obs !== null && exp !== obs && final;
    case "PENDING":
      return observed && !final;
    default:
      return true;
  }
}

// assess is spec 07 §6.1 on the declarative definition: the effect
// verifier's assessment, recomputed offline. Reason order is fixed.
function assess(def, ctx, response, ev) {
  const reasons = [];
  const limitations = [];
  if (ev.retrieval_method !== "INTENTRAX_PULL") reasons.push("AGENT_SUPPLIED_EVIDENCE");
  if (ev.reasons.includes(RETRIEVAL_NOT_INDEPENDENT) || (ctx.executorID !== null && ev.retrieval_principal_ref === ctx.executorID)) reasons.push(RETRIEVAL_NOT_INDEPENDENT);
  if (!ev.source_reachable) reasons.push("SOURCE_UNREACHABLE");
  if (ev.source_reachable && response === null) reasons.push("OBSERVATION_MISSING");
  const scope = { arguments: ctx.arguments, record: ctx.admission };
  if (ev.reasons.includes(PROBE_NOT_TARGETED) || (response !== null && !evalTemplate(def.probe.query, scope, false).ok)) reasons.push(PROBE_NOT_TARGETED);
  let sourceAuthentication = "NONE";
  let observedState = null;
  let finality = "UNKNOWN";
  let operationStatus = null;
  let attribution = "NOT_ASSESSED";
  let transactionID = null;
  if (response !== null) {
    if (response.status !== 200) reasons.push(`SOURCE_ERROR_${response.status}`);
    // The channel is the effect verifier's attestation; offline, only an
    // Intentrax pull can carry it. A signed mismatch is a lowering, kept.
    if (ev.source_authentication === "CHANNEL_AUTHENTICATED" && ev.retrieval_method === "INTENTRAX_PULL") sourceAuthentication = "CHANNEL_AUTHENTICATED";
    else if (ev.source_authentication === "SIGNED_RECEIPT_MISMATCH") sourceAuthentication = "SIGNED_RECEIPT_MISMATCH";
    if (sourceAuthentication === "CHANNEL_AUTHENTICATED") limitations.push(L.SOURCE_RESPONSE_NOT_THIRD_PARTY_SIGNED);
    else reasons.push("SOURCE_RESPONSE_UNAUTHENTICATED");
    if (response.status === 200) {
      const c = { ...scope, response: response.body };
      const picked = isBound(def, c) ? selectOne(def, c) : { ok: false };
      if (!picked.ok) {
        reasons.push("OBSERVATION_NOT_BOUND_TO_RECORD");
      } else {
        if (own(def, "select")) c.selected = picked.selected;
        observedState = evalTemplate(def.observed, c, true).value;
        const f = resolve(c, pointerTokens(def.finality.field));
        if (f.found && f.value !== null) finality = def.finality.final_values.some((v) => same(v, f.value)) ? "FINAL" : "PENDING";
        if (f.found && typeof f.value === "string") operationStatus = f.value;
        const t = resolve(c, pointerTokens(def.attribution.transaction_id));
        attribution = t.found && nonEmpty(t.value) ? "CORRELATED" : "NOT_FOUND";
        if (attribution === "CORRELATED") transactionID = t.value;
      }
    }
  }
  reasons.push(...timeReasons(ev.observed_at, ctx.reference, def.max_age_seconds));
  const expectedStateHashValue = expectedStateHash(def, ctx);
  const observedStateHash = observedState === null ? null : effectStateHash(observedState);
  const observedResult = reasons.length > 0 ? "INSUFFICIENT_EVIDENCE" : "OBSERVED";
  let result;
  if (reasons.length > 0) result = "INSUFFICIENT_EVIDENCE";
  else if (ctx.claimed === null) {
    result = "INSUFFICIENT_EVIDENCE";
    reasons.push("REPORT_STATUS_UNRECOGNISED");
  } else if (ctx.claimed === "PENDING" || finality !== "FINAL") {
    result = "PENDING";
    reasons.push(ctx.claimed === "PENDING" ? "EXECUTION_NOT_FINAL" : "SOURCE_STATE_NOT_FINAL");
  } else if (expectedStateHashValue === null) {
    result = "INSUFFICIENT_EVIDENCE";
    reasons.push("EXPECTATION_NOT_DERIVABLE_FROM_RECORD");
  } else if (expectedStateHashValue === observedStateHash) {
    result = "CONFIRMED";
  } else {
    result = "CONTRADICTED";
    reasons.push("OBSERVED_STATE_DIFFERS_FROM_ADMITTED_EFFECT");
  }
  if (result === "CONFIRMED" && attribution !== "CORRELATED") limitations.push(L.EFFECT_NOT_ATTRIBUTED_TO_THIS_EXECUTION);
  return {
    result, observedResult, reasons, limitations, sourceAuthentication, attribution, transactionID, expectedStateHash: expectedStateHashValue, observedStateHash,
    freshness: { consistency_model: def.consistency_model, finality, max_age_seconds: def.max_age_seconds, operation_status: operationStatus },
  };
}

// expectedStateHash is the expected state of the claimed outcome, from the
// admitted arguments and the record only (null when not derivable).
function expectedStateHash(def, ctx) {
  if (ctx.claimed !== "APPLIED" && ctx.claimed !== "NOT_APPLIED") return null;
  const template = def.expected[ctx.claimed];
  if (template === null) return null;
  const r = evalTemplate(template, { arguments: ctx.arguments, record: ctx.admission }, false);
  return r.ok ? effectStateHash(r.value) : null;
}

// applyEffectEvidence puts the two rows into a verification assessment and
// derives the verdict again. EFFECT_NOT_VERIFIED is dropped once neither row
// carries it; the rows' own limitations are added.
export function applyEffectEvidence(assessment, check, limitationText = {}) {
  if (check === null) return assessment;
  const replaced = { [DIMENSION_OBSERVED]: check.observed, [DIMENSION_CONFIRMED]: check.confirmed };
  const assessments = assessment.assessments.map((a) => (own(replaced, a.dimension) ? { ...replaced[a.dimension] } : a));
  const keep = check.observed.limitations.includes(L.EFFECT_NOT_VERIFIED) || check.confirmed.limitations.includes(L.EFFECT_NOT_VERIFIED);
  const codes = assessment.limitations.map((l) => l.code).filter((c) => keep || c !== L.EFFECT_NOT_VERIFIED);
  for (const c of [...check.observed.limitations, ...check.confirmed.limitations]) if (!codes.includes(c)) codes.push(c);
  const texts = { ...ASSURANCE_LIMITATION_TEXT, ...EFFECT_LIMITATION_TEXT, ...limitationText };
  const old = new Map(assessment.limitations.map((l) => [l.code, l.text]));
  const verdict = deriveAssuranceVerdict(Object.fromEntries(assessments.map((a) => [a.dimension, a.result])), assessment.assurance_profile);
  return { ...assessment, verdict, assessments, limitations: codes.map((code) => ({ code, text: old.get(code) ?? texts[code] })) };
}
