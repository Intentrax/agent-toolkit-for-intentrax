// Hosted approvals mode (optional, flag-gated by `hosted.enabled` in the
// approvals config): the gate submits the v1.1 admission request to the
// Intentrax engine (POST /v1/agent/admissions, spec 01 §3) and acts on the
// receipt (`intentrax.runtime.agent_admission_receipt/1.1`):
//
//   PENDING_APPROVAL  refused; the receipt's approval_request names what a
//                     person approves (console approve_url, or
//                     `intentrax approve` locally)
//   DENIED            refused, with the engine's admission_reason
//   ADMITTED          the execute-time re-check of spec 01 §4.3 against the
//                     ADMITTED binding the engine returned (its
//                     arguments_hash, never one the agent declared), then
//                     allowed
//
// Any transport, HTTP or receipt problem refuses the call (fail closed). The
// receipt is unsigned (spec 01 §3.3); the signed decision record is the AEP it
// names, which `intentrax verify-proof` checks.

import { PROFILE_ANY, parseJson, parseTime } from "../envelope/index.mjs";
import { EXECUTE_RECHECK_PROFILE, recheck } from "./recheck.mjs";

export const RECEIPT_SCHEMA_V11 = "intentrax.runtime.agent_admission_receipt/1.1";
export const ADMISSIONS_PATH = "/v1/agent/admissions";
export const HOSTED_CODE = Object.freeze({
  UNAVAILABLE: "HOSTED_ADMISSION_UNAVAILABLE",
  REFUSED: "HOSTED_ADMISSION_REFUSED",
  RECEIPT_INVALID: "HOSTED_RECEIPT_INVALID",
  RECEIPT_MISMATCH: "HOSTED_RECEIPT_MISMATCH",
  PENDING: "APPROVAL_PENDING",
  DENIED: "ADMISSION_DENIED",
  EXPIRED: "ADMISSION_EXPIRED",
  NO_KEY: "HOSTED_API_KEY_MISSING",
});
const MAX_RECEIPT_BYTES = 256 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_APPROVALS = 16;

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export class HostedError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "HostedError";
    this.code = code;
  }
}

// submitAdmission({hosted, tenantId, envelope, approvals, env, fetchImpl}) -> receipt object
export async function submitAdmission({ hosted, tenantId, envelope, approvals = [], env = process.env, fetchImpl = globalThis.fetch }) {
  const apiKey = env[hosted.apiKeyEnv];
  if (typeof apiKey !== "string" || apiKey === "") throw new HostedError(HOSTED_CODE.NO_KEY, `hosted approvals mode is on but ${hosted.apiKeyEnv} is not set`);
  if (typeof fetchImpl !== "function") throw new HostedError(HOSTED_CODE.UNAVAILABLE, "this Node.js has no fetch (Node 18+ is required for hosted mode)");
  const body = { ...envelope };
  if (approvals.length > 0) body.approvals = approvals.slice(0, MAX_APPROVALS);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), hosted.timeoutMs);
  let res;
  let text;
  try {
    res = await fetchImpl(hosted.apiBase + ADMISSIONS_PATH, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "x-intentrax-api-key": apiKey, "x-intentrax-tenant-id": tenantId },
      body: JSON.stringify(body),
      redirect: "error",
      signal: controller.signal,
    });
    text = await res.text();
  } catch (err) {
    throw new HostedError(HOSTED_CODE.UNAVAILABLE, err?.name === "AbortError" ? `no answer within ${hosted.timeoutMs} ms` : `request failed (${err?.message ?? err})`);
  } finally {
    clearTimeout(timer);
  }
  if (text.length > MAX_RECEIPT_BYTES) throw new HostedError(HOSTED_CODE.RECEIPT_INVALID, "the receipt is too large");
  if (!res.ok) {
    const reason = res.headers?.get?.("x-intentrax-reason-code");
    throw new HostedError(HOSTED_CODE.REFUSED, `HTTP ${res.status}${reason ? ` ${String(reason).slice(0, 80)}` : ""}`);
  }
  try {
    return parseJson(text, PROFILE_ANY);
  } catch (err) {
    throw new HostedError(HOSTED_CODE.RECEIPT_INVALID, `the receipt is not valid JSON (${err.message})`);
  }
}

// hostedOutcome(receipt, {tenantId, requestHash, argumentsHash, target,
// outgoingArguments, nowMs}) ->
//   {outcome: "ALLOW"|"DENY", code, status, detail, refusal?, receipt_summary}
export function hostedOutcome(receipt, { tenantId, requestHash, target, outgoingArguments, nowMs, rpcId = null }) {
  const deny = (code, detail, extra = {}) => ({ outcome: "DENY", code, detail, ...extra });
  if (!isObject(receipt) || receipt.schema_version !== RECEIPT_SCHEMA_V11) return deny(HOSTED_CODE.RECEIPT_INVALID, `expected a ${RECEIPT_SCHEMA_V11} receipt`);
  if (receipt.tenant_id !== tenantId) return deny(HOSTED_CODE.RECEIPT_MISMATCH, "the receipt names another tenant");
  if (receipt.admission_request_hash !== requestHash) return deny(HOSTED_CODE.RECEIPT_MISMATCH, "the engine admitted a different request than the gate sent");
  const status = receipt.admission_status;
  const summary = {
    admission_status: typeof status === "string" ? status : null,
    admission_reason: typeof receipt.admission_reason === "string" ? receipt.admission_reason.slice(0, 80) : null,
    aep_hash: isObject(receipt.record) && typeof receipt.record.aep_hash === "string" ? receipt.record.aep_hash : null,
  };
  if (status === "PENDING_APPROVAL") {
    const ar = receipt.approval_request;
    if (!isObject(ar) || ar.admission_request_hash !== requestHash) return deny(HOSTED_CODE.RECEIPT_INVALID, "PENDING_APPROVAL without an approval request for this call", { receipt_summary: summary });
    return deny(HOSTED_CODE.PENDING, "the engine holds this call for a person's approval", {
      receipt_summary: summary,
      approval_request: {
        approval_request_id: typeof ar.approval_request_id === "string" ? ar.approval_request_id.slice(0, 64) : null,
        constraint_id: typeof ar.constraint_id === "string" ? ar.constraint_id : null,
        policy: isObject(ar.policy) ? ar.policy : null,
        expires_at: typeof ar.expires_at === "string" ? ar.expires_at : null,
        approve_url: typeof ar.approve_url === "string" && /^https:\/\/[^\s]+$/.test(ar.approve_url) ? ar.approve_url.slice(0, 300) : null,
      },
    });
  }
  if (status === "DENIED") return deny(HOSTED_CODE.DENIED, `the engine denied it (${summary.admission_reason ?? "no reason"})`, { receipt_summary: summary });
  if (status !== "ADMITTED") return deny(HOSTED_CODE.RECEIPT_INVALID, `unknown admission_status ${JSON.stringify(status)}`);
  // ADMITTED: the sealed condition, its window, the record, then the re-check.
  if (receipt.execute_recheck !== EXECUTE_RECHECK_PROFILE) return deny(HOSTED_CODE.RECEIPT_INVALID, `an ADMITTED receipt must carry execute_recheck ${EXECUTE_RECHECK_PROFILE}`, { receipt_summary: summary });
  if (!summary.aep_hash || !HEX64.test(summary.aep_hash)) return deny(HOSTED_CODE.RECEIPT_INVALID, "an ADMITTED receipt must name its decision record", { receipt_summary: summary });
  let before;
  try {
    before = parseTime(receipt.execute_before);
  } catch {
    return deny(HOSTED_CODE.RECEIPT_INVALID, "execute_before is not a strict RFC 3339 time", { receipt_summary: summary });
  }
  if (!(BigInt(nowMs) * 1_000_000n < before)) return deny(HOSTED_CODE.EXPIRED, `the admission expired at ${receipt.execute_before}`, { receipt_summary: summary });
  const refusal = recheck(
    { admission_request_hash: receipt.admission_request_hash, arguments_hash: receipt.arguments_hash, tool_name: target.tool_name, server_id: target.server_id },
    rpcId,
    target.tool_name,
    target.server_id,
    outgoingArguments,
  );
  if (refusal) return deny(refusal.error.data.intentrax_code, "the execute-time re-check failed (spec 01 §4.3)", { refusal, receipt_summary: summary });
  return { outcome: "ALLOW", code: "ADMITTED", detail: `admitted by the engine (record ${summary.aep_hash.slice(0, 16)}…)`, receipt_summary: summary };
}
