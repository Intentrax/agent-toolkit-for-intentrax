// CALLER_AUTHENTICITY (docs/architecture/specs/04-caller-signed-requests.md
// §8, as amended in §12). The record seals the caller's signed statement in
// admission_binding.caller_attestation. This module checks it offline
// against a tenant key directory snapshot the relying party trusts.
//
// The dimension is optional: it is present only when the record seals a
// caller_attestation, so every other report keeps its dimensions unchanged.
// The check order and codes are the shared Go/TS proposal in the notes file
// r2b-verifier-wire.md: record-only checks first, then directory trust, then
// a compromise revocation, then the key windows.
//
// Library only. verify-proof wires it in an SDK release.

import { PROFILE_ANY, PURPOSE, parseEnvelope, parseJson, parseTime, serialize, verifyEnvelope } from "../envelope/index.mjs";
import { parseDirectoryDocument, selfAssertedDirectoryKeys } from "../preapproval/directory.mjs";

export const CALLER_STATEMENT_PAYLOAD_TYPE = "intentrax.caller_statement/0.1";
export const PRODUCTION_AUDIENCE = "https://api.intentrax.com/v1/agent/admissions";
export const DIMENSION = "CALLER_AUTHENTICITY";

export const CALLER_CODE = Object.freeze({
  MALFORMED: "CALLER_STATEMENT_MALFORMED",
  TENANT_MISMATCH: "CALLER_TENANT_MISMATCH",
  REQUEST_HASH_MISMATCH: "CALLER_REQUEST_HASH_MISMATCH",
  AUDIENCE_INVALID: "CALLER_AUDIENCE_INVALID",
  TIME_INVALID: "CALLER_TIME_INVALID",
  DIRECTORY_NOT_SUPPLIED: "TENANT_KEY_DIRECTORY_NOT_SUPPLIED",
  DIRECTORY_NOT_TRUSTED: "TENANT_KEY_DIRECTORY_NOT_TRUSTED",
  DIRECTORY_HEAD_NOT_FOUND: "TENANT_KEY_DIRECTORY_HEAD_NOT_FOUND",
  DIRECTORY_FORKED: "TENANT_KEY_DIRECTORY_FORKED",
  KEY_UNKNOWN: "CALLER_KEY_UNKNOWN",
  KEY_ENTRY_MISMATCH: "CALLER_KEY_ENTRY_MISMATCH",
  PURPOSE_MISMATCH: "CALLER_PURPOSE_MISMATCH",
  SIGNATURE_INVALID: "CALLER_SIGNATURE_INVALID",
  PRINCIPAL_MISMATCH: "CALLER_PRINCIPAL_MISMATCH",
  KEY_REVOKED_COMPROMISED: "CALLER_KEY_REVOKED_COMPROMISED",
  KEY_NOT_VALID_AT_SIGNING_TIME: "CALLER_KEY_NOT_VALID_AT_SIGNING_TIME",
  VERIFIED: "CALLER_SIGNATURE_VERIFIED",
});

export const CALLER_LIMITATION_TEXT = Object.freeze({
  CALLER_KEY_VOUCHED_BY_INTENTRAX: "The caller's key is trusted because the Intentrax tenant key directory lists it. The relying party did not pin the tenant's caller keys itself.",
  CALLER_KEY_CUSTODY_NOT_ATTESTED: "The signature shows that the holder of the tenant's registered caller key made this request. Which agent or person held the key depends on the tenant's key custody.",
});

const C = CALLER_CODE;
const MAX_WINDOW_NS = 300n * 1_000_000_000n;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const PAYLOAD_MEMBERS = ["admission_request_hash", "audience", "caller", "expires_at", "nonce", "schema_version", "signed_at", "tenant_id"];
const CALLER_TYPES = new Set(["AGENT", "SYSTEM"]);
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const exactly = (o, names) => isObject(o) && Object.keys(o).length === names.length && names.every((n) => Object.prototype.hasOwnProperty.call(o, n));
const nonEmpty = (v) => typeof v === "string" && v !== "";
const abs = (n) => (n < 0n ? -n : n);

// assessCallerAuthenticity returns the CALLER_AUTHENTICITY row, or null when
// the record seals no caller_attestation.
//   tenantID: the record's tenant.
//   admission: the sealed admission_binding (preapproval sealedAdmissionBinding().binding).
//   inputs: {directories, pinnedDirectoryHeads, directoryKeys, allowedAudiences}
//     directories: tenant key directory documents (raw JSON or parsed);
//     pinnedDirectoryHeads: heads the relying party pinned out of band;
//     directoryKeys: a KeyResolver for TENANT_KEY_DIRECTORY keys
//       (published_key_set/1.2), or null;
//     allowedAudiences: audiences accepted besides PRODUCTION_AUDIENCE.
// The row also carries `caller`: {key_id, key_version, principal_id,
// principal_type, signed_at, directory_trust} when the statement parsed.
export function assessCallerAuthenticity(tenantID, admission, inputs = {}) {
  if (!isObject(admission) || !isObject(admission.caller_attestation)) return null;
  const attestation = admission.caller_attestation;
  const failed = (code, extra = {}) => row("FAILED", null, [code], [], extra);
  const insufficient = (code, extra = {}) => row("INSUFFICIENT_EVIDENCE", null, [code], [], extra);

  // 1. The statement itself.
  let envelope;
  let raw;
  try {
    raw = serialize(attestation.envelope, PROFILE_ANY);
    envelope = parseEnvelope(raw);
  } catch {
    return failed(C.MALFORMED);
  }
  const p = envelope.payload;
  if (envelope.payloadType !== CALLER_STATEMENT_PAYLOAD_TYPE || !exactly(p, PAYLOAD_MEMBERS) || !exactly(p.caller, ["principal_id", "principal_type"])
    || !nonEmpty(p.tenant_id) || !nonEmpty(p.audience) || !HEX64.test(p.admission_request_hash ?? "") || !HEX32.test(p.nonce ?? "")
    || !nonEmpty(p.caller.principal_id) || !CALLER_TYPES.has(p.caller.principal_type) || typeof p.signed_at !== "string" || typeof p.expires_at !== "string"
    || !HEX64.test(attestation.key_entry_hash ?? "")) {
    return failed(C.MALFORMED);
  }
  const caller = { key_id: envelope.signature.keyId, key_version: envelope.signature.keyVersion, principal_id: p.caller.principal_id, principal_type: p.caller.principal_type, signed_at: p.signed_at };

  // 2–5. Record-only checks: they need no directory.
  if (p.tenant_id !== tenantID) return failed(C.TENANT_MISMATCH, { caller });
  if (p.admission_request_hash !== admission.admission_request_hash) return failed(C.REQUEST_HASH_MISMATCH, { caller });
  const extra = inputs.allowedAudiences ?? [];
  if (!Array.isArray(extra) || !extra.every(nonEmpty)) throw new TypeError("allowedAudiences must be an array of non-empty strings");
  const audiences = new Set([PRODUCTION_AUDIENCE, ...extra]);
  if (!audiences.has(p.audience)) return failed(C.AUDIENCE_INVALID, { caller });
  let signedAt;
  let expiresAt;
  let decidedAt;
  try {
    signedAt = parseTime(p.signed_at);
    expiresAt = parseTime(p.expires_at);
    decidedAt = parseTime(admission.decided_at);
  } catch {
    return failed(C.TIME_INVALID, { caller });
  }
  if (!(expiresAt > signedAt) || expiresAt - signedAt > MAX_WINDOW_NS || abs(decidedAt - signedAt) > MAX_WINDOW_NS || !(decidedAt < expiresAt)) {
    return failed(C.TIME_INVALID, { caller });
  }

  // 6. Directory trust at the record's sealed head.
  const head = typeof admission.tenant_key_directory_head === "string" ? admission.tenant_key_directory_head : "";
  const directory = resolveDirectory(tenantID, head, inputs);
  if (directory.code === C.DIRECTORY_FORKED) return failed(C.DIRECTORY_FORKED, { caller });
  if (directory.atHead === null) return insufficient(directory.code, { caller });
  const withTrust = { caller: { ...caller, directory_trust: directory.trust } };

  // 7–11. The key, as the directory registered it at the record's head.
  const state = directory.atHead.keyState(envelope.signature.keyId, envelope.signature.keyVersion);
  if (!state) return insufficient(C.KEY_UNKNOWN, withTrust);
  if (state.entryHash !== attestation.key_entry_hash) return failed(C.KEY_ENTRY_MISMATCH, withTrust);
  if (state.key.purpose !== PURPOSE.CALLER_REQUEST) return failed(C.PURPOSE_MISMATCH, withTrust);
  let verified;
  try {
    // The envelope check against the snapshot at the record's head: integrity,
    // the registered public key and purpose. Its time verdict is replaced by
    // rule 13, which also needs decided_at.
    verified = verifyEnvelope(raw, { payloadType: CALLER_STATEMENT_PAYLOAD_TYPE, signingTimeField: "signed_at", purpose: PURPOSE.CALLER_REQUEST }, directory.atHead);
  } catch {
    return failed(C.MALFORMED, withTrust);
  }
  if (!verified.integrityOk || verified.code === "SIGNER_KEY_MISMATCH") return failed(C.SIGNATURE_INVALID, withTrust);
  if (verified.code === "SIGNER_PURPOSE_MISMATCH") return failed(C.PURPOSE_MISMATCH, withTrust);
  if (state.key.principal_id !== p.caller.principal_id || state.key.principal_type !== p.caller.principal_type) return failed(C.PRINCIPAL_MISMATCH, withTrust);

  // 12. A compromise revocation in ANY trusted snapshot untrusts every
  // signature by the key, whatever signed_at claims.
  const compromised = directory.trusted.some((s) => s.keyState(envelope.signature.keyId, envelope.signature.keyVersion)?.revocationReason === "KEY_COMPROMISE");
  if (compromised) return insufficient(C.KEY_REVOKED_COMPROMISED, withTrust);

  // 13. Valid at both the record's decided_at and the statement's signed_at
  // (spec 04 §12 A-1): window, retirement, routine revocation. The strictest
  // trusted snapshot that still knows the key decides.
  for (const snapshot of [directory.atHead, ...directory.trusted]) {
    const key = snapshot.resolveKey(envelope.signature.keyId, envelope.signature.keyVersion);
    if (!key) continue;
    if (!validAt(key, decidedAt) || !validAt(key, signedAt)) return failed(C.KEY_NOT_VALID_AT_SIGNING_TIME, withTrust);
  }

  const vouched = directory.trust !== "PINNED_HEAD";
  return row(
    "VERIFIED",
    vouched ? "INTENTRAX_DECISION" : "THIRD_PARTY_ATTESTED",
    [C.VERIFIED],
    [...(vouched ? ["CALLER_KEY_VOUCHED_BY_INTENTRAX"] : []), "CALLER_KEY_CUSTODY_NOT_ATTESTED"],
    withTrust,
  );
}

function validAt(key, t) {
  if (key.validFrom !== undefined && t < key.validFrom) return false;
  if (key.validUntil !== undefined && t >= key.validUntil) return false;
  if (key.revokedAt !== undefined && t >= key.revokedAt) return false;
  return true;
}

function row(result, provenance, reasons, limitations, extra) {
  return { dimension: DIMENSION, result, provenance, reasons, limitations, ...extra };
}

// resolveDirectory finds the snapshot at the record's head in a trusted
// directory document. Trust is a pinned head the chain reaches (PINNED_HEAD,
// preferred) or a TENANT_KEY_DIRECTORY key (VOUCHED_BY_INTENTRAX), as for
// approval evidence. Every trusted snapshot is kept for the revocation
// checks (spec 04 §6: the newest snapshot a verifier can obtain). Two trusted
// snapshots that disagree at the same entry_seq are a fork.
export function resolveDirectory(tenantID, head, inputs) {
  const out = { atHead: null, trust: "", code: C.DIRECTORY_NOT_SUPPLIED, trusted: [] };
  const docs = inputs.directories ?? [];
  if (docs.length === 0) return out;
  out.code = C.DIRECTORY_NOT_TRUSTED;
  for (const raw of docs) {
    for (const { snapshot, trust } of trustedSnapshots(tenantID, head, raw, inputs)) {
      out.trusted.push(snapshot);
      let atHead;
      try {
        atHead = snapshot.at(head);
      } catch {
        if (out.atHead === null) out.code = C.DIRECTORY_HEAD_NOT_FOUND;
        continue;
      }
      if (out.atHead === null || (trust === "PINNED_HEAD" && out.trust !== "PINNED_HEAD")) {
        Object.assign(out, { atHead, trust, code: "" });
      }
    }
  }
  if (forked(out.trusted)) return { ...out, atHead: null, code: C.DIRECTORY_FORKED };
  return out;
}

// trustedSnapshots: every way a directory document is trusted, as in the Go
// approval-evidence verifier (offlineproof directoryContext.verify):
// - up to EACH pinned head that the record's head precedes, on the hash
//   chain alone (PINNED_HEAD);
// - in full when the TENANT_KEY_DIRECTORY key vouches for every entry
//   (VOUCHED_BY_INTENTRAX).
// All of them feed the compromise, key-window and fork checks, so neither an
// older pin nor the order of pins can hide a later revocation another
// trusted snapshot shows. Entries after the newest pin stay self-asserted
// unless the directory key vouches for them.
function trustedSnapshots(tenantID, head, raw, inputs) {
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
            const reached = snapshot.at(pinned);
            reached.at(head); // the record's head is at or before the pinned head
            out.push({ snapshot: reached, trust: "PINNED_HEAD" });
          } catch {
            // this pinned head is not in the document, or precedes the record's head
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
      if (snapshot.tenantID === tenantID) out.push({ snapshot, trust: "VOUCHED_BY_INTENTRAX" });
    } catch {
      // not vouched
    }
  }
  return out;
}

function forked(snapshots) {
  const bySeq = new Map();
  for (const s of snapshots) {
    for (const e of s.entries) {
      const seq = e.payload.entry_seq;
      const seen = bySeq.get(seq);
      if (seen !== undefined && seen !== e.envelopeHash) return true;
      bySeq.set(seq, e.envelopeHash);
    }
  }
  return false;
}

// callerAuthenticityStatement says the result in words, for the report.
export function callerAuthenticityStatement(r) {
  if (r === null) return "";
  const who = r.caller ? `${r.caller.principal_type} ${r.caller.principal_id} (key ${r.caller.key_id} v${r.caller.key_version})` : "the caller";
  if (r.result === "VERIFIED") {
    const trust = r.provenance === "THIRD_PARTY_ATTESTED" ? "a tenant key directory head you pinned" : "the Intentrax tenant key directory";
    return `Signed by ${who}, a key registered for this tenant in ${trust}. Which agent or person held the key depends on the tenant's key custody.`;
  }
  if (r.result === "INSUFFICIENT_EVIDENCE") return `The request carries a caller signature by ${who}, but it could not be checked (${r.reasons[0]}).`;
  return `The caller signature does not check out (${r.reasons[0]}); this record must not be relied on as caller-signed.`;
}
