// Decision replay (docs/architecture/specs/06-replay.md §3.1–§3.2, §3.4).
//
// A third party re-derives an admission decision offline from the verified
// record and the inputs it binds: facts -> policy evaluation -> constraint
// statuses -> caller signature -> admission outcome. Each step is MATCH,
// MISMATCH or NOT_REPLAYABLE(reason). Nothing here contacts Intentrax or the
// tool, and nothing is fetched: policy documents are only those supplied.
//
// Step 1 of §3.2 (integrity and signer trust) is the offline verifier's
// (verify-proof): pass only a record whose signatures and pinned AEP_RECORD
// keys it has checked. A record whose own members are malformed or
// inconsistent throws ReplayError RECORD_INVALID, as verify-proof fails
// closed on it.
//
// Every input is accepted only when it hashes to a value the signed record
// seals. An input that does not is never used and never a pass: it is listed
// in rejected_inputs and the step that needed it is NOT_REPLAYABLE. A
// MISMATCH is evidence against the record.
//
// The Go port is engine/internal/verificationinfra/offlineproof/replay.go;
// both replay docs/architecture/specs/vectors/06-replay-cases.json.
import { PROFILE_INT, digest, parseTime, verifyCommitment } from "../envelope/index.mjs";
import {
  ADMISSION_REQUEST_EVENT_FIELDS,
  POLICY_BINDING_PROFILE_V12,
  admissionPolicyEvent,
  argumentsHash,
  checkAdmissionConsistency,
  checkApprovalEvidence,
  decodeFactMap,
  openDisclosures,
  rederiveFacts,
  sealedAdmissionBinding,
  sealedPolicyBindingV12,
} from "../preapproval/index.mjs";
import { assessCallerAuthenticity } from "../caller/index.mjs";
import { compilePolicyDocument, evaluateCompiledPolicy, policyExecutionEventHash, policyReevaluationMismatches } from "../index.js";

export const DECISION_INPUTS_SCHEMA_VERSION = "intentrax.replay.decision_inputs/0.1";
export const DECISION_REPORT_SCHEMA_VERSION = "intentrax.replay.decision_report/0.1";
export const DOMAIN_TENANT_SETTINGS = "INTENTRAX_TENANT_ADMISSION_SETTINGS_V0_1";

export const REPLAY = Object.freeze({ MATCH: "MATCH", MISMATCH: "MISMATCH", NOT_REPLAYABLE: "NOT_REPLAYABLE" });
export const DECISION_STEPS = Object.freeze(["FACTS", "POLICY", "CONSTRAINTS", "CALLER", "ADMISSION"]);

// Names in missing_inputs.
export const DECISION_INPUT = Object.freeze({
  POLICY_DOCUMENT: "policy_document",
  ARGUMENTS: "arguments",
  FACT_MAP: "fact_map",
  OPENINGS: "commitment_openings",
  APPROVALS: "approvals",
  APPROVER_SET: "approver_set",
  DIRECTORY: "tenant_key_directory",
  DIRECTORY_TRUST: "tenant_key_directory_trust",
  APPROVAL_SERVICE_KEY: "approval_service_key",
  TENANT_SETTINGS: "tenant_settings",
});

// Why an input was not accepted (rejected_inputs[].reason).
export const REJECTED = Object.freeze({
  OPENING_NOT_BOUND: "OPENING_NOT_BOUND",
  OPENING_INVALID: "OPENING_INVALID",
  ARGUMENTS_HASH_NOT_OPENED: "ARGUMENTS_HASH_NOT_OPENED",
  ARGUMENTS_NOT_CANONICALISABLE: "ARGUMENTS_NOT_CANONICALISABLE",
  ARGUMENTS_HASH_MISMATCH: "ARGUMENTS_HASH_MISMATCH",
  FACT_MAP_NOT_BOUND: "FACT_MAP_NOT_BOUND",
  FACT_MAP_INVALID: "FACT_MAP_INVALID",
  FACT_MAP_HASH_MISMATCH: "FACT_MAP_HASH_MISMATCH",
  POLICY_DOCUMENT_INVALID: "POLICY_DOCUMENT_INVALID",
  POLICY_DOCUMENT_HASH_MISMATCH: "POLICY_DOCUMENT_HASH_MISMATCH",
  TENANT_SETTINGS_NOT_BOUND: "TENANT_SETTINGS_NOT_BOUND",
  TENANT_SETTINGS_INVALID: "TENANT_SETTINGS_INVALID",
  TENANT_SETTINGS_HASH_MISMATCH: "TENANT_SETTINGS_HASH_MISMATCH",
});

// Step reasons.
export const DECISION_REASON = Object.freeze({
  NOT_AN_ADMISSION_RECORD: "NOT_AN_ADMISSION_RECORD",
  POLICY_BINDING_NOT_SEALED: "POLICY_BINDING_NOT_SEALED",
  POLICY_BINDING_NOT_ADMISSION_LANE: "POLICY_BINDING_NOT_ADMISSION_LANE",
  OPENING_VALUE_OUT_OF_CONTRACT: "OPENING_VALUE_OUT_OF_CONTRACT",
  FACTS_WITHHELD: "FACTS_WITHHELD",
  EXECUTION_EVENT_HASH_MISMATCH: "EXECUTION_EVENT_HASH_MISMATCH",
  ARGUMENTS_NOT_SUPPLIED: "ARGUMENTS_NOT_SUPPLIED",
  FACT_MAP_NOT_SUPPLIED: "FACT_MAP_NOT_SUPPLIED",
  FACTS_NOT_REDERIVED: "FACTS_NOT_REDERIVED",
  EVENT_NOT_REBUILT: "EVENT_NOT_REBUILT",
  POLICY_DOCUMENT_NOT_SUPPLIED: "POLICY_DOCUMENT_NOT_SUPPLIED",
  POLICY_EVALUATION_FAILED: "POLICY_EVALUATION_FAILED",
  POLICY_EVALUATION_MISMATCH: "POLICY_EVALUATION_MISMATCH",
  PRIOR_STEP_MISMATCH: "PRIOR_STEP_MISMATCH",
  PRIOR_STEP_NOT_REPLAYABLE: "PRIOR_STEP_NOT_REPLAYABLE",
  TENANT_SETTINGS_NOT_SUPPLIED: "TENANT_SETTINGS_NOT_SUPPLIED",
  ADMISSION_OUTCOME_MISMATCH: "ADMISSION_OUTCOME_MISMATCH",
});

export class ReplayError extends Error {
  constructor(code, message, fields = []) {
    super(message);
    this.code = code;
    this.fields = fields;
  }
}
export const REPLAY_ERROR = Object.freeze({ INPUTS_INVALID: "DECISION_INPUTS_INVALID", RECORD_INVALID: "RECORD_INVALID" });

const HEX64 = /^[0-9a-f]{64}$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

const INPUT_MEMBERS = ["aep_hash", "approvals", "approver_sets", "arguments", "fact_map", "openings", "policy_document", "schema_version", "tenant_key_directories", "tenant_settings"];
const ARRAY_MEMBERS = ["approvals", "approver_sets", "openings", "tenant_key_directories"];
const OBJECT_MEMBERS = ["arguments", "fact_map", "tenant_settings"];

// decodeDecisionInputs strictly decodes an intentrax.replay.decision_inputs/0.1
// document (a parsed JSON value). Absent members are not supplied; a member
// that is present must be well formed (null is never "absent"). aep_hash must
// name the record being replayed. Throws ReplayError DECISION_INPUTS_INVALID
// with the invalid fields, sorted.
export function decodeDecisionInputs(raw, aepHash) {
  if (!isObject(raw)) throw new ReplayError(REPLAY_ERROR.INPUTS_INVALID, "decision inputs must be a JSON object", ["decision_inputs"]);
  const fields = [];
  for (const k of Object.keys(raw)) if (!INPUT_MEMBERS.includes(k)) fields.push(`decision_inputs.${k}`);
  if (raw.schema_version !== DECISION_INPUTS_SCHEMA_VERSION) fields.push("decision_inputs.schema_version");
  if (typeof raw.aep_hash !== "string" || !HEX64.test(raw.aep_hash) || raw.aep_hash !== aepHash) fields.push("decision_inputs.aep_hash");
  for (const k of ARRAY_MEMBERS) if (own(raw, k) && !Array.isArray(raw[k])) fields.push(`decision_inputs.${k}`);
  for (const k of OBJECT_MEMBERS) if (own(raw, k) && !isObject(raw[k])) fields.push(`decision_inputs.${k}`);
  if (own(raw, "policy_document") && !isObject(raw.policy_document) && typeof raw.policy_document !== "string") fields.push("decision_inputs.policy_document");
  if (Array.isArray(raw.openings)) {
    raw.openings.forEach((o, i) => {
      if (!isObject(o) || Object.keys(o).length !== 2 || typeof o.commitment !== "string" || !isObject(o.opening)) fields.push(`decision_inputs.openings[${i}]`);
    });
  }
  if (fields.length > 0) {
    const sorted = [...new Set(fields)].sort();
    throw new ReplayError(REPLAY_ERROR.INPUTS_INVALID, `decision inputs invalid: ${sorted.join(",")}`, sorted);
  }
  return {
    policyDocument: own(raw, "policy_document") ? raw.policy_document : null,
    arguments: own(raw, "arguments") ? raw.arguments : null,
    factMap: own(raw, "fact_map") ? raw.fact_map : null,
    tenantSettings: own(raw, "tenant_settings") ? raw.tenant_settings : null,
    openings: raw.openings ?? [],
    approvals: raw.approvals ?? [],
    approverSets: raw.approver_sets ?? [],
    directories: raw.tenant_key_directories ?? [],
  };
}

// ---------------------------------------------------------------- tenant settings (§3.4)

const SETTINGS_BOOLEANS = ["allow_tenant_declared_servers", "require_pinned_tools", "third_party_tools"];
const SETTINGS_MEMBERS = ["allow_tenant_declared_servers", "approval_max_seconds", "caller_signature", "execute_window_seconds", "policy_binding_mode", "require_pinned_tools", "third_party_tools"];
const CALLER_SIGNATURE_MODES = ["OFF", "OPTIONAL", "REQUIRED"];
const POLICY_BINDING_MODES = ["DISABLED", "RECORD_ONLY", "ENFORCE"];

// decodeTenantSettings checks the settings object of spec 06 §3.4 with the
// engine's rules (runtime/preapproval TenantSettings.Validate). Returns the
// settings or null.
export function decodeTenantSettings(s) {
  if (!isObject(s)) return null;
  const keys = Object.keys(s).sort();
  if (keys.join(",") !== SETTINGS_MEMBERS.join(",")) return null;
  if (!SETTINGS_BOOLEANS.every((k) => typeof s[k] === "boolean")) return null;
  const ranged = (v, max) => Number.isSafeInteger(v) && v >= 1 && v <= max;
  if (!ranged(s.approval_max_seconds, 86400) || !ranged(s.execute_window_seconds, 3600)) return null;
  if (!CALLER_SIGNATURE_MODES.includes(s.caller_signature) || !POLICY_BINDING_MODES.includes(s.policy_binding_mode)) return null;
  if (s.policy_binding_mode === "ENFORCE" && (!s.third_party_tools || s.allow_tenant_declared_servers)) return null;
  return s;
}

// tenantSettingsHash is D("INTENTRAX_TENANT_ADMISSION_SETTINGS_V0_1", settings), JCS-INT.
export const tenantSettingsHash = (settings) => digest(DOMAIN_TENANT_SETTINGS, settings, PROFILE_INT);

// ---------------------------------------------------------------- replay

// replayDecision re-derives the admission decision of a verified record.
//   record: {tenantID, aepHash, canonicalAEPJSON} (verified by verify-proof)
//   rawInputs: a decision_inputs/0.1 document (parsed JSON)
//   options: {pinnedDirectoryHeads, directoryKeys, approvalServiceKeys,
//     allowedAudiences}: the relying party's own trust anchors (KeyResolvers
//     from envelope pinnedKeys, or null), never taken from the inputs.
// Returns an intentrax.replay.decision_report/0.1 object. Throws ReplayError.
export function replayDecision(record, rawInputs, options = {}) {
  const inputs = decodeDecisionInputs(rawInputs, record.aepHash);
  const aepJSON = record.canonicalAEPJSON;
  let aep;
  try {
    aep = JSON.parse(aepJSON);
  } catch {
    throw new ReplayError(REPLAY_ERROR.RECORD_INVALID, "canonical AEP is not JSON");
  }
  const sealed = sealedAdmissionBinding(aepJSON);
  if (sealed.invalid.length > 0) throw new ReplayError(REPLAY_ERROR.RECORD_INVALID, `admission_binding invalid: ${sealed.invalid.join(",")}`);
  const admission = sealed.binding;
  const report = (result, steps, extra = {}) => ({
    schema_version: DECISION_REPORT_SCHEMA_VERSION,
    aep_hash: record.aepHash,
    result,
    steps,
    missing_inputs: [],
    rejected_inputs: [],
    ...extra,
  });
  if (admission === null) return report(REPLAY.NOT_REPLAYABLE, [], { reason: DECISION_REASON.NOT_AN_ADMISSION_RECORD });
  if (!isObject(aep) || !own(aep, "policy_binding")) return report(REPLAY.NOT_REPLAYABLE, [], { reason: DECISION_REASON.POLICY_BINDING_NOT_SEALED });
  if (!isObject(aep.policy_binding) || aep.policy_binding.binding_profile !== POLICY_BINDING_PROFILE_V12) {
    return report(REPLAY.NOT_REPLAYABLE, [], { reason: DECISION_REASON.POLICY_BINDING_NOT_ADMISSION_LANE });
  }
  const parsedPolicy = sealedPolicyBindingV12(aep.policy_binding);
  if (parsedPolicy.invalid.length > 0 || parsedPolicy.binding === null) {
    throw new ReplayError(REPLAY_ERROR.RECORD_INVALID, `policy_binding invalid: ${parsedPolicy.invalid.join(",")}`);
  }
  const policy = parsedPolicy.binding;
  if (!isObject(policy.evaluated_facts) || policy.evaluated_facts.lane !== "ADMISSION") {
    return report(REPLAY.NOT_REPLAYABLE, [], { reason: DECISION_REASON.POLICY_BINDING_NOT_ADMISSION_LANE });
  }
  const inconsistency = checkAdmissionConsistency(aepJSON, admission, policy);
  if (inconsistency !== "") throw new ReplayError(REPLAY_ERROR.RECORD_INVALID, `admission record inconsistent: ${inconsistency}`);

  const rejected = [];
  const missing = new Set();
  const reject = (input, reason) => rejected.push({ input, reason });

  // Openings: only those of a commitment this record seals, that open it.
  const wanted = new Map();
  if (admission.disclosure === "COMMITTED" && typeof admission.tool_commitment === "string") wanted.set(admission.tool_commitment, "tool");
  for (const w of policy.evaluated_facts.withheld ?? []) wanted.set(w.commitment, w.field);
  if (policy.evaluated_facts.event_salt_commitment) wanted.set(policy.evaluated_facts.event_salt_commitment, "eeo.commitment_salt");
  const openings = [];
  let contradicting = false;
  inputs.openings.forEach((o, i) => {
    const field = wanted.get(o.commitment);
    if (field === undefined) return reject(`openings[${i}]`, REJECTED.OPENING_NOT_BOUND);
    try {
      verifyCommitment(o.commitment, o.opening);
    } catch {
      return reject(`openings[${i}]`, REJECTED.OPENING_INVALID);
    }
    if (o.opening.field !== field) return reject(`openings[${i}]`, REJECTED.OPENING_INVALID);
    // The opening is the record's own commitment; a value out of contract is
    // evidence against the record, never a rejected input.
    try {
      openDisclosures(admission, policy, { openings: [o], arguments: [] });
    } catch {
      contradicting = true;
      return undefined;
    }
    openings.push(o);
    return undefined;
  });

  // Arguments, against the sealed (or opened) arguments_hash.
  const boundArgumentsHash = openDisclosures(admission, policy, { openings, arguments: [] }).argumentsHash;
  let argumentsAccepted = false;
  if (inputs.arguments !== null) {
    let hash = null;
    if (boundArgumentsHash === "") {
      reject("arguments", REJECTED.ARGUMENTS_HASH_NOT_OPENED);
    } else {
      try {
        hash = argumentsHash(inputs.arguments);
      } catch {
        reject("arguments", REJECTED.ARGUMENTS_NOT_CANONICALISABLE);
      }
      if (hash !== null && hash !== boundArgumentsHash) reject("arguments", REJECTED.ARGUMENTS_HASH_MISMATCH);
      argumentsAccepted = hash !== null && hash === boundArgumentsHash;
    }
  }
  const opened = openDisclosures(admission, policy, { openings, arguments: argumentsAccepted ? [inputs.arguments] : [] });

  // Fact map, against fact_map_hash.
  let factMap = null;
  if (inputs.factMap !== null) {
    if (typeof policy.fact_map_hash !== "string" || policy.fact_map_hash === "") {
      reject("fact_map", REJECTED.FACT_MAP_NOT_BOUND);
    } else {
      let decoded = null;
      try {
        decoded = decodeFactMap(inputs.factMap);
      } catch {
        reject("fact_map", REJECTED.FACT_MAP_INVALID);
      }
      if (decoded !== null && decoded.hash !== policy.fact_map_hash) reject("fact_map", REJECTED.FACT_MAP_HASH_MISMATCH);
      else if (decoded !== null) factMap = inputs.factMap;
    }
  }

  // Policy document, against source_policy_hash.
  let compiled = null;
  if (inputs.policyDocument !== null) {
    const text = typeof inputs.policyDocument === "string" ? inputs.policyDocument : JSON.stringify(inputs.policyDocument);
    let candidate = null;
    try {
      candidate = compilePolicyDocument(text, [...ADMISSION_REQUEST_EVENT_FIELDS]);
    } catch {
      reject("policy_document", REJECTED.POLICY_DOCUMENT_INVALID);
    }
    if (candidate !== null && candidate.bytecode.bytecode_header_domain.policy_hash !== policy.source_policy_hash) reject("policy_document", REJECTED.POLICY_DOCUMENT_HASH_MISMATCH);
    else if (candidate !== null) compiled = candidate;
  }

  // Tenant settings, against tenant_settings_hash (§3.4).
  let settings = null;
  if (inputs.tenantSettings !== null) {
    const decoded = decodeTenantSettings(inputs.tenantSettings);
    if (typeof admission.tenant_settings_hash !== "string") reject("tenant_settings", REJECTED.TENANT_SETTINGS_NOT_BOUND);
    else if (decoded === null) reject("tenant_settings", REJECTED.TENANT_SETTINGS_INVALID);
    else if (tenantSettingsHash(decoded) !== admission.tenant_settings_hash) reject("tenant_settings", REJECTED.TENANT_SETTINGS_HASH_MISMATCH);
    else settings = decoded;
  }

  // ---- FACTS
  const facts = policy.evaluated_facts;
  const derived = facts.source === "ENGINE_DERIVED_FROM_ARGUMENTS";
  const factsDetail = { source: facts.source };
  let event = null;
  let factsStep;
  if (contradicting) {
    factsStep = step("FACTS", REPLAY.MISMATCH, DECISION_REASON.OPENING_VALUE_OUT_OF_CONTRACT, factsDetail);
  } else {
    const rebuilt = admissionPolicyEvent(aepJSON, policy, { facts: opened.facts, salt: opened.salt });
    if (rebuilt.notRechecked) {
      missing.add(DECISION_INPUT.OPENINGS);
      factsStep = step("FACTS", REPLAY.NOT_REPLAYABLE, DECISION_REASON.FACTS_WITHHELD, factsDetail);
    } else {
      event = rebuilt.event;
      factsDetail.execution_event_hash = policyExecutionEventHash(event);
      if (factsDetail.execution_event_hash !== policy.execution_event_hash) {
        factsStep = step("FACTS", REPLAY.MISMATCH, DECISION_REASON.EXECUTION_EVENT_HASH_MISMATCH, factsDetail);
      } else if (!derived) {
        factsStep = step("FACTS", REPLAY.MATCH, "", factsDetail);
      } else {
        factsDetail.fact_map_hash = policy.fact_map_hash;
        factsDetail.rederived = false;
        if (!argumentsAccepted) {
          // COMMITTED: the arguments are bound only through the opened tool_commitment.
          if (boundArgumentsHash === "") missing.add(DECISION_INPUT.OPENINGS);
          missing.add(DECISION_INPUT.ARGUMENTS);
        }
        if (factMap === null) missing.add(DECISION_INPUT.FACT_MAP);
        if (!argumentsAccepted) factsStep = step("FACTS", REPLAY.NOT_REPLAYABLE, DECISION_REASON.ARGUMENTS_NOT_SUPPLIED, factsDetail);
        else if (factMap === null) factsStep = step("FACTS", REPLAY.NOT_REPLAYABLE, DECISION_REASON.FACT_MAP_NOT_SUPPLIED, factsDetail);
        else {
          let ok = false;
          try {
            ok = rederiveFacts(policy, opened, [factMap]);
          } catch {
            factsStep = step("FACTS", REPLAY.MISMATCH, DECISION_REASON.FACTS_NOT_REDERIVED, factsDetail);
          }
          if (factsStep === undefined) {
            factsDetail.rederived = ok;
            factsStep = ok ? step("FACTS", REPLAY.MATCH, "", factsDetail) : step("FACTS", REPLAY.NOT_REPLAYABLE, DECISION_REASON.FACTS_NOT_REDERIVED, factsDetail);
          }
        }
      }
    }
  }

  // ---- POLICY
  let policyStep;
  if (event === null) {
    policyStep = step("POLICY", REPLAY.NOT_REPLAYABLE, DECISION_REASON.EVENT_NOT_REBUILT);
  } else if (compiled === null) {
    missing.add(DECISION_INPUT.POLICY_DOCUMENT);
    policyStep = step("POLICY", REPLAY.NOT_REPLAYABLE, DECISION_REASON.POLICY_DOCUMENT_NOT_SUPPLIED);
  } else {
    let recomputed = null;
    try {
      recomputed = evaluateCompiledPolicy(compiled, event);
    } catch {
      policyStep = step("POLICY", REPLAY.MISMATCH, DECISION_REASON.POLICY_EVALUATION_FAILED);
    }
    if (recomputed !== null) {
      const detail = { decision: recomputed.decision, rule_id: recomputed.rule_id, evaluation_hash: recomputed.evaluation_hash };
      const mismatches = policyReevaluationMismatches(policy, recomputed);
      policyStep = mismatches.length > 0
        ? step("POLICY", REPLAY.MISMATCH, DECISION_REASON.POLICY_EVALUATION_MISMATCH, { ...detail, mismatches })
        : step("POLICY", REPLAY.MATCH, "", detail);
    }
  }

  // ---- CONSTRAINTS (spec 02 §5: the sealed evidence re-checked as the
  // verifier does; a verified set reproduces the sealed status and hash).
  const checks = checkApprovalEvidence(record.tenantID, admission, policy, opened.argumentsHash, {
    attachments: inputs.approvals,
    approverSets: inputs.approverSets,
    directories: inputs.directories,
    pinnedDirectoryHeads: options.pinnedDirectoryHeads ?? [],
    directoryKeys: options.directoryKeys ?? null,
    approvalServiceKeys: options.approvalServiceKeys ?? null,
  });
  const constraintRows = policy.constraints.map((c) => {
    const base = { constraint_id: c.constraint_id, type: c.type, status: c.status };
    if (c.status !== "SATISFIED" && c.status !== "REJECTED") return { ...base, result: REPLAY.MATCH };
    const check = checks.find((k) => k.constraint_id === c.constraint_id);
    if (check.status === "VERIFIED") return { ...base, result: REPLAY.MATCH };
    if (check.status === "INVALID") return { ...base, result: REPLAY.MISMATCH, code: check.code };
    const input = check.status === "NOT_SUPPLIED" ? DECISION_INPUT.APPROVALS : APPROVAL_CODE_INPUT[check.code];
    if (input) missing.add(input);
    return { ...base, result: REPLAY.NOT_REPLAYABLE, code: check.code };
  });
  const firstWith = (result) => constraintRows.find((r) => r.result === result);
  const constraintsStep = firstWith(REPLAY.MISMATCH)
    ? step("CONSTRAINTS", REPLAY.MISMATCH, `APPROVAL_EVIDENCE_INVALID:${firstWith(REPLAY.MISMATCH).code}`, { constraints: constraintRows })
    : firstWith(REPLAY.NOT_REPLAYABLE)
      ? step("CONSTRAINTS", REPLAY.NOT_REPLAYABLE, `APPROVAL_EVIDENCE_${firstWith(REPLAY.NOT_REPLAYABLE).code}`, { constraints: constraintRows })
      : step("CONSTRAINTS", REPLAY.MATCH, "", { constraints: constraintRows });

  // ---- CALLER (spec 04 §7 conditions 1–6, without the nonce cache).
  const caller = assessCallerAuthenticity(record.tenantID, admission, {
    directories: inputs.directories,
    pinnedDirectoryHeads: options.pinnedDirectoryHeads ?? [],
    directoryKeys: options.directoryKeys ?? null,
    allowedAudiences: options.allowedAudiences ?? [],
  });
  let callerStep;
  if (caller === null) {
    callerStep = step("CALLER", REPLAY.MATCH, "", { attested: false });
  } else {
    const detail = { attested: true, caller_result: caller.result, reasons: caller.reasons };
    if (caller.result === "VERIFIED") callerStep = step("CALLER", REPLAY.MATCH, "", detail);
    else if (caller.result === "FAILED") callerStep = step("CALLER", REPLAY.MISMATCH, caller.reasons[0], detail);
    else {
      const input = CALLER_CODE_INPUT[caller.reasons[0]];
      if (input) missing.add(input);
      callerStep = step("CALLER", REPLAY.NOT_REPLAYABLE, caller.reasons[0], detail);
    }
  }

  // ---- ADMISSION (spec 03 §5, the RECORD_ONLY rule, spec 01 §7 and the
  // tenant settings in force).
  const prior = [factsStep, policyStep, constraintsStep, callerStep];
  const settingsMissing = typeof admission.tenant_settings_hash === "string" && settings === null;
  if (settingsMissing) missing.add(DECISION_INPUT.TENANT_SETTINGS);
  let admissionStep;
  if (prior.some((s) => s.result === REPLAY.MISMATCH)) {
    admissionStep = step("ADMISSION", REPLAY.NOT_REPLAYABLE, DECISION_REASON.PRIOR_STEP_MISMATCH);
  } else if (prior.some((s) => s.result === REPLAY.NOT_REPLAYABLE)) {
    admissionStep = step("ADMISSION", REPLAY.NOT_REPLAYABLE, DECISION_REASON.PRIOR_STEP_NOT_REPLAYABLE);
  } else if (settingsMissing) {
    admissionStep = step("ADMISSION", REPLAY.NOT_REPLAYABLE, DECISION_REASON.TENANT_SETTINGS_NOT_SUPPLIED);
  } else {
    admissionStep = admissionOutcomeStep(admission, policy, settings);
  }

  const steps = [factsStep, policyStep, constraintsStep, callerStep, admissionStep];
  const mismatch = steps.find((s) => s.result === REPLAY.MISMATCH);
  const result = mismatch ? REPLAY.MISMATCH : steps.every((s) => s.result === REPLAY.MATCH) ? REPLAY.MATCH : REPLAY.NOT_REPLAYABLE;
  return report(result, steps, {
    ...(mismatch ? { first_mismatch: mismatch.step } : {}),
    missing_inputs: result === REPLAY.NOT_REPLAYABLE ? [...missing].sort() : [],
    rejected_inputs: rejected,
  });
}

// The input a NOT_RECHECKED approval check lacks.
const APPROVAL_CODE_INPUT = Object.freeze({
  TENANT_KEY_DIRECTORY_NOT_SUPPLIED: DECISION_INPUT.DIRECTORY,
  TENANT_KEY_DIRECTORY_HEAD_NOT_IN_SNAPSHOT: DECISION_INPUT.DIRECTORY,
  TENANT_KEY_DIRECTORY_NOT_TRUSTED: DECISION_INPUT.DIRECTORY_TRUST,
  APPROVER_SET_NOT_SUPPLIED: DECISION_INPUT.APPROVER_SET,
  APPROVAL_SERVICE_KEY_NOT_PINNED: DECISION_INPUT.APPROVAL_SERVICE_KEY,
  TOOL_COMMITMENT_NOT_OPENED: DECISION_INPUT.OPENINGS,
});

// The input an INSUFFICIENT_EVIDENCE caller row lacks.
const CALLER_CODE_INPUT = Object.freeze({
  TENANT_KEY_DIRECTORY_NOT_SUPPLIED: DECISION_INPUT.DIRECTORY,
  TENANT_KEY_DIRECTORY_HEAD_NOT_FOUND: DECISION_INPUT.DIRECTORY,
  TENANT_KEY_DIRECTORY_NOT_TRUSTED: DECISION_INPUT.DIRECTORY_TRUST,
});

function step(name, result, reason = "", detail = undefined) {
  return { step: name, result, ...(reason ? { reason } : {}), ...(detail !== undefined ? { detail } : {}) };
}

// admissionOutcomeStep recomputes admission_status and admission_reason. It
// runs only after every prior step matched, so the decision and constraint
// statuses it reads are the re-derived ones.
function admissionOutcomeStep(admission, policy, settings) {
  const mismatches = [];
  let status;
  let reason;
  const rejected = policy.constraints.some((c) => c.status === "REJECTED");
  if (policy.enforcement === "ENFORCED") {
    const otherType = policy.constraints.some((c) => c.type !== "REQUIRE_APPROVAL");
    const unapproved = policy.constraints.some((c) => c.status !== "SATISFIED");
    if (policy.decision === "NON_COMPLIANT") [status, reason] = ["DENIED", "POLICY_NON_COMPLIANT"];
    else if (policy.decision === "ERROR") [status, reason] = ["DENIED", "POLICY_EVALUATION_ERROR"];
    else if (rejected) [status, reason] = ["DENIED", "APPROVAL_REJECTED"];
    else if (otherType) [status, reason] = ["DENIED", "CONSTRAINT_TYPE_NOT_ENFORCEABLE"];
    else if (unapproved) [status, reason] = ["DENIED", "APPROVAL_MISSING"];
    else [status, reason] = ["ADMITTED", "ADMISSION_CONTRACT_SATISFIED"];
  } else {
    // RECORD_ONLY: the policy never decides; only a sealed rejection denies.
    [status, reason] = rejected ? ["DENIED", "APPROVAL_REJECTED"] : ["ADMITTED", "ADMISSION_CONTRACT_SATISFIED"];
  }
  if (admission.admission_status !== status) mismatches.push("admission_binding.admission_status");
  if (admission.admission_reason !== reason) mismatches.push("admission_binding.admission_reason");
  if (settings !== null) {
    const mode = policy.enforcement === "ENFORCED" ? "ENFORCE" : "RECORD_ONLY";
    if (settings.policy_binding_mode !== mode) mismatches.push("tenant_settings.policy_binding_mode");
    if (settings.caller_signature === "REQUIRED" && !own(admission, "caller_attestation")) mismatches.push("tenant_settings.caller_signature");
    if (admission.admission_status === "ADMITTED") {
      // execute_before = decided_at truncated to the second + the window.
      const decided = parseTime(admission.decided_at);
      const second = 1_000_000_000n;
      const truncated = decided - (((decided % second) + second) % second);
      if (parseTime(admission.execute_before) !== truncated + BigInt(settings.execute_window_seconds) * second) {
        mismatches.push("tenant_settings.execute_window_seconds");
      }
    }
  }
  const detail = { admission_status: status, admission_reason: reason, enforcement: policy.enforcement };
  return mismatches.length > 0
    ? step("ADMISSION", REPLAY.MISMATCH, DECISION_REASON.ADMISSION_OUTCOME_MISMATCH, { ...detail, mismatches: mismatches.sort() })
    : step("ADMISSION", REPLAY.MATCH, "", detail);
}

// decisionReplayFirstLine is the CLI's first output line (§3.3), for
// example "REPLAY MATCH: DENIED (POLICY_NON_COMPLIANT, rule.deny-large-refund) re-derived from arguments".
export function decisionReplayFirstLine(report) {
  const admission = report.steps.find((s) => s.step === "ADMISSION");
  const policy = report.steps.find((s) => s.step === "POLICY");
  const facts = report.steps.find((s) => s.step === "FACTS");
  if (report.result === REPLAY.MISMATCH) return `REPLAY MISMATCH: ${report.first_mismatch} (${report.steps.find((s) => s.step === report.first_mismatch).reason})`;
  if (report.result === REPLAY.NOT_REPLAYABLE) {
    return report.reason ? `REPLAY NOT_REPLAYABLE: ${report.reason}` : `REPLAY NOT_REPLAYABLE: missing ${report.missing_inputs.join(", ") || "trust in the supplied inputs"}`;
  }
  const how = facts.detail.rederived ? "re-derived from arguments" : "re-derived from the sealed facts";
  return `REPLAY MATCH: ${admission.detail.admission_status} (${admission.detail.admission_reason}, ${policy.detail.rule_id}) ${how}`;
}
