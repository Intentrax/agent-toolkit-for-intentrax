// Assurance levels L1–L4 (docs/architecture/specs/09-assurance-level-issuance.md
// §3.1 and §4, approved 2026-11-28 with L-1…L-4). The verifier side only:
// nothing issues aep.assurance_target yet.
//
// - sealedAssuranceTarget: the trailing AEP member assurance_target
//   (intentrax.aep.assurance_target/0.1), read from the signed canonical AEP
//   bytes. A present member that is malformed or out of contract (L4, a
//   profile that does not match its level) fails closed (spec 00 §9.7).
// - selectAssuranceProfile: the stronger of the record's target
//   (LEGACY_DECISION_RECORD without one) and the relying party's profile. A
//   relying party may ask for more, never less.
// - applyAssuranceSelection: the last step of an assessment. It assesses
//   under the selected profile (deriveAssuranceVerdict unchanged, V-1
//   included), applies the L2 caller rule (a target of L2 or above without a
//   VERIFIED CALLER_AUTHENTICITY is capped at INSUFFICIENT_EVIDENCE, reason
//   CALLER_NOT_AUTHENTICATED_FOR_TARGET; decision L-3) and writes schema
//   intentrax.verification.assessment/0.2. Without a target or a relying-party
//   profile it returns the 0.1 assessment untouched.
// - assuranceStatement: the one-line wording; a level is stated only with
//   VERIFIED_FOR_SCOPE.
//
// Port-parity with the Go verifier (engine/internal/registrylayer/persistence/
// assurance_target.go, engine/internal/verificationinfra/offlineproof/
// assurance.go), pinned by docs/architecture/specs/vectors/09-assurance-level-cases.json.
//
// verify-proof (cli/intentrax.mjs) uses it from SDK 1.16.0: sealedAssuranceTarget
// fails a malformed target closed, applyAssuranceSelection is the last step of
// the assessment, and --profile is the relying party's profile.

import { PROFILE_INT, serialize } from "../envelope/index.mjs";
import { deriveAssuranceVerdict } from "../index.js";

export const ASSURANCE_TARGET_PROFILE = "intentrax.aep.assurance_target/0.1";
export const ASSESSMENT_SCHEMA_VERSION_V01 = "intentrax.verification.assessment/0.1";
export const ASSESSMENT_SCHEMA_VERSION_V02 = "intentrax.verification.assessment/0.2";

export const PROFILE_ORDER = Object.freeze([
  "LEGACY_DECISION_RECORD",
  "DECISION_RECORD",
  "AUTHORIZED_AND_ATTESTED",
  "EFFECT_CONFIRMED",
  "CAUSAL_CHAIN",
]);
// The profiles' required dimensions (offlineproof.AssuranceProfiles, unchanged).
export const ASSURANCE_PROFILES = Object.freeze({
  LEGACY_DECISION_RECORD: ["RECORD_INTEGRITY"],
  DECISION_RECORD: ["RECORD_INTEGRITY", "SIGNER_AUTHENTICITY", "AUTHORIZATION"],
  AUTHORIZED_AND_ATTESTED: ["RECORD_INTEGRITY", "SIGNER_AUTHENTICITY", "AUTHORIZATION", "EXECUTION_ATTESTED"],
  EFFECT_CONFIRMED: ["RECORD_INTEGRITY", "SIGNER_AUTHENTICITY", "AUTHORIZATION", "EFFECT_OBSERVED", "EFFECT_CONFIRMED"],
  CAUSAL_CHAIN: ["RECORD_INTEGRITY", "SIGNER_AUTHENTICITY", "AUTHORIZATION", "EFFECT_OBSERVED", "EFFECT_CONFIRMED", "CAUSAL_CHAIN"],
});
export const PROFILE_LEVELS = Object.freeze({ DECISION_RECORD: "L1", AUTHORIZED_AND_ATTESTED: "L2", EFFECT_CONFIRMED: "L3", CAUSAL_CHAIN: "L4" });
// The levels a record may target (§3.1); L4 is reserved and refused.
export const TARGET_LEVEL_PROFILES = Object.freeze({ L1: "DECISION_RECORD", L2: "AUTHORIZED_AND_ATTESTED", L3: "EFFECT_CONFIRMED" });

export const PROFILE_SOURCE = Object.freeze({ RECORD_TARGET: "RECORD_TARGET", RELYING_PARTY: "RELYING_PARTY", LEGACY: "LEGACY" });
export const REASON_CALLER_NOT_AUTHENTICATED_FOR_TARGET = "CALLER_NOT_AUTHENTICATED_FOR_TARGET";
export const REASON_NO_CALLER_ATTESTATION = "NO_CALLER_ATTESTATION";

// The fixed dimensions, in report order (offlineproof.AssuranceDimensions).
const FIXED_DIMENSIONS = ["RECORD_INTEGRITY", "SIGNER_AUTHENTICITY", "AUTHORIZATION", "EXECUTION_REPORTED", "EXECUTION_ATTESTED", "EFFECT_OBSERVED", "EFFECT_CONFIRMED", "CAUSAL_CHAIN"];
const SATISFYING = new Set(["VERIFIED", "ATTESTED", "OBSERVED", "CONFIRMED"]);
const PRECEDENCE = { VERIFICATION_FAILED: 0, INTEGRITY_ONLY: 1, CONFLICTING_EVIDENCE: 2, PENDING_FINALITY: 3, INSUFFICIENT_EVIDENCE: 4, VERIFIED_FOR_SCOPE: 5 };

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);

// assuranceTargetInvalidFields validates one parsed member (§3.1) and returns
// the sorted invalid-field names (empty when valid). null, or anything but an
// object, is "assurance_target"; a missing or unknown member is
// "assurance_target.members"; a level other than L1–L3 is
// "assurance_target.level"; a profile that is not L1–L3's, or not the valid
// level's own, is "assurance_target.profile".
export function assuranceTargetInvalidFields(member) {
  if (!isObject(member)) return ["assurance_target"];
  const keys = Object.keys(member);
  if (keys.length !== 3 || !["binding_profile", "level", "profile"].every((k) => own(member, k))) return ["assurance_target.members"];
  const fields = [];
  if (member.binding_profile !== ASSURANCE_TARGET_PROFILE) fields.push("assurance_target.binding_profile");
  const known = typeof member.level === "string" && own(TARGET_LEVEL_PROFILES, member.level);
  if (!known) fields.push("assurance_target.level");
  const targetable = typeof member.profile === "string" && Object.values(TARGET_LEVEL_PROFILES).includes(member.profile);
  if (!targetable || (known && member.profile !== TARGET_LEVEL_PROFILES[member.level])) fields.push("assurance_target.profile");
  return [...new Set(fields)].sort();
}

// sealedAssuranceTarget extracts aep.assurance_target from the signed
// canonical AEP. {target: null, invalid: []} when the AEP carries none (or
// is not a JSON object); {target, invalid: []} when valid; {target: null,
// invalid: [...]} when present but malformed: the caller must then fail
// verification closed. The member must be the AEP's last member in its exact
// canonical bytes (`,"assurance_target":` + JCS(member) + `}`); otherwise
// "assurance_target.encoding".
export function sealedAssuranceTarget(canonicalAepJson) {
  let aep;
  try {
    aep = JSON.parse(canonicalAepJson);
  } catch {
    return { target: null, invalid: [] };
  }
  if (!isObject(aep) || !own(aep, "assurance_target")) return { target: null, invalid: [] };
  const member = aep.assurance_target;
  const invalid = assuranceTargetInvalidFields(member);
  if (invalid.length > 0) return { target: null, invalid };
  const target = { binding_profile: member.binding_profile, level: member.level, profile: member.profile };
  if (!canonicalAepJson.endsWith(',"assurance_target":' + serialize(target, PROFILE_INT) + "}")) {
    return { target: null, invalid: ["assurance_target.encoding"] };
  }
  return { target, invalid: [] };
}

// withoutTrailingAssuranceTarget removes a valid trailing assurance_target,
// so the member before it (record_sequence) can apply its own trailing-bytes
// rule. Any other text is returned unchanged.
export function withoutTrailingAssuranceTarget(canonicalAepJson) {
  const { target } = sealedAssuranceTarget(canonicalAepJson);
  if (target === null) return canonicalAepJson;
  return canonicalAepJson.slice(0, -(',"assurance_target":' + serialize(target, PROFILE_INT) + "}").length) + "}";
}

// selectAssuranceProfile applies §4 item 1. relyingPartyProfile is "" (or
// null) for none; an unknown name throws. The source is RELYING_PARTY only
// when it raised the profile above the record's; RECORD_TARGET when the
// record carries a target; LEGACY otherwise.
export function selectAssuranceProfile(target, relyingPartyProfile = "") {
  const recordProfile = target ? target.profile : "LEGACY_DECISION_RECORD";
  const source = target ? PROFILE_SOURCE.RECORD_TARGET : PROFILE_SOURCE.LEGACY;
  const recordRank = PROFILE_ORDER.indexOf(recordProfile);
  if (recordRank < 0) throw new Error(`unknown assurance profile ${recordProfile}`);
  if (!relyingPartyProfile) return { profile: recordProfile, source };
  const rank = PROFILE_ORDER.indexOf(relyingPartyProfile);
  if (rank < 0) throw new Error(`unknown assurance profile ${relyingPartyProfile}`);
  return rank > recordRank ? { profile: relyingPartyProfile, source: PROFILE_SOURCE.RELYING_PARTY } : { profile: recordProfile, source };
}

const targetNeedsCaller = (target) => target !== null && PROFILE_ORDER.indexOf(target.profile) >= PROFILE_ORDER.indexOf("AUTHORIZED_AND_ATTESTED");

// applyAssuranceSelection moves an assessment built under
// LEGACY_DECISION_RECORD to the selected profile, applies the L2 caller rule
// and, with schemaV02 (the default), writes schema 0.2. The hosted verify
// keeps 0.1 (spec 09 §5, decision L-4): schemaV02 false keeps the 0.1 shape
// but still assesses under the target. Rows are never changed by the
// profile, only the verdict. Without a target or a relying-party profile the
// assessment is returned unchanged.
export function applyAssuranceSelection(assessment, { target = null, relyingPartyProfile = "", schemaV02 = true } = {}) {
  if (target === null && !relyingPartyProfile) return assessment;
  const { profile, source } = selectAssuranceProfile(target, relyingPartyProfile);
  const assessments = assessment.assessments.map((row) => ({ ...row }));
  let capped = false;
  if (targetNeedsCaller(target)) {
    let index = assessments.findIndex((row) => row.dimension === "CALLER_AUTHENTICITY");
    if (index < 0) {
      // The record seals no caller statement: the row the target requires is
      // added after the fixed dimensions.
      let at = 0;
      assessments.forEach((row, i) => {
        if (FIXED_DIMENSIONS.includes(row.dimension)) at = i + 1;
      });
      assessments.splice(at, 0, { dimension: "CALLER_AUTHENTICITY", result: "INSUFFICIENT_EVIDENCE", provenance: null, reasons: [REASON_NO_CALLER_ATTESTATION], limitations: [] });
      index = at;
    }
    const row = assessments[index];
    if (row.result !== "VERIFIED") {
      capped = true;
      if (!row.reasons.includes(REASON_CALLER_NOT_AUTHENTICATED_FOR_TARGET)) row.reasons = [...row.reasons, REASON_CALLER_NOT_AUTHENTICATED_FOR_TARGET];
    }
  }
  const results = Object.fromEntries(assessments.map((row) => [row.dimension, row.result]));
  let verdict = deriveAssuranceVerdict(results, profile);
  if (capped && PRECEDENCE[verdict] > PRECEDENCE.INSUFFICIENT_EVIDENCE) verdict = "INSUFFICIENT_EVIDENCE";
  const required = [...ASSURANCE_PROFILES[profile]];
  if (!schemaV02) {
    return { ...assessment, assurance_profile: profile, required_dimensions: required, verdict, assessments };
  }
  return {
    schema_version: ASSESSMENT_SCHEMA_VERSION_V02,
    assurance_profile: profile,
    profile_source: source,
    target_level: target ? target.level : null,
    assurance_level: verdict === "VERIFIED_FOR_SCOPE" ? (PROFILE_LEVELS[profile] ?? null) : null,
    required_dimensions: required,
    verdict,
    // 0.1's ALLOW and DENY, kept in 0.2 (owner decision 2026-12-02).
    decision_outcome: assessment.decision_outcome ?? null,
    assessments,
    limitations: assessment.limitations,
    completeness: assessment.completeness ?? null,
  };
}

// assuranceStatement is the one-line wording of a 0.2 assessment's level
// (spec 09 §4.5), for example
// "Target L3, not met: INSUFFICIENT_EVIDENCE (EFFECT_CONFIRMED: PENDING)".
// "" for a 0.1 assessment. The Go verifier uses the same wording.
export function assuranceStatement(a) {
  if (a.schema_version !== ASSESSMENT_SCHEMA_VERSION_V02) return "";
  if (a.verdict === "VERIFIED_FOR_SCOPE") {
    return a.assurance_level ? `Assurance level ${a.assurance_level} (${a.assurance_profile}): verified for scope` : `Verified for scope under ${a.assurance_profile}: no assurance level`;
  }
  let subject = `Profile ${a.assurance_profile}`;
  if (a.profile_source === PROFILE_SOURCE.RELYING_PARTY) subject = `Relying-party profile ${a.assurance_profile}`;
  else if (a.target_level) subject = `Target ${a.target_level}`;
  const results = Object.fromEntries(a.assessments.map((row) => [row.dimension, row.result]));
  const decided = [];
  const add = (dimension) => decided.push(`${dimension}: ${results[dimension] ?? "INSUFFICIENT_EVIDENCE"}`);
  if (a.verdict === "VERIFICATION_FAILED" || a.verdict === "CONFLICTING_EVIDENCE") {
    const want = a.verdict === "VERIFICATION_FAILED" ? "FAILED" : "CONTRADICTED";
    for (const row of a.assessments) if (row.result === want) add(row.dimension);
  } else if (a.verdict === "INTEGRITY_ONLY") {
    add("SIGNER_AUTHENTICITY");
  } else {
    for (const dimension of a.required_dimensions) {
      const result = results[dimension];
      const pending = a.verdict === "PENDING_FINALITY";
      if (result === undefined || (pending && result === "PENDING") || (!pending && !SATISFYING.has(result))) add(dimension);
    }
    for (const row of a.assessments) {
      if (row.dimension === "CALLER_AUTHENTICITY" && row.reasons.includes(REASON_CALLER_NOT_AUTHENTICATED_FOR_TARGET) && a.verdict === "INSUFFICIENT_EVIDENCE") add(row.dimension);
    }
  }
  return `${subject}, not met: ${a.verdict} (${decided.join(", ")})`;
}
