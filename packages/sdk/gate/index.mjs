// The approvals gate shared by `intentrax guard` (Claude Code PreToolUse hook)
// and `intentrax mcp proxy`. See gate/README.md.
//
// gateApprovals(...) decides one approval-required call:
//   - local mode: a valid signed approval for this exact call must sit in the
//     approvals inbox; it is then counted once in the consumed-approval
//     ledger (approvals.mjs, ledger.mjs);
//   - hosted mode (approvals config `hosted.enabled`): the call is submitted
//     to the engine and runs only when ADMITTED and the execute-time re-check
//     passes (hosted.mjs, recheck.mjs).
// Every error refuses the call. Nothing here is trust-bearing on its own: the
// local ledger and the gate's decision are local state; a hosted ADMITTED
// decision is the engine's signed record.

import {
  GATE_CODE,
  GateError,
  approveCommand,
  buildLocalRequest,
  checkAndConsume,
  gateTarget,
  readInbox,
  writePending,
} from "./approvals.mjs";
import { HOSTED_CODE, HostedError, hostedOutcome, submitAdmission } from "./hosted.mjs";
import { appendConsumed, consumedKey, withLedger } from "./ledger.mjs";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Written by the gate (in the protected pending folder) when the engine holds
// this exact request as PENDING_APPROVAL: the engine's own policy then
// requires an approval for it, so a later ADMITTED for the same request hash
// was admitted with one (spec 02 §4.2, ENFORCE).
export const ENGINE_PENDING_MARKER = "engine-pending.json";
export const ADMITTED_WITHOUT_APPROVAL = "ADMITTED_WITHOUT_APPROVAL";

export * from "./approvals.mjs";
export * from "./ledger.mjs";
export * from "./recheck.mjs";
export * from "./hosted.mjs";

const short = (h) => (typeof h === "string" ? h.slice(0, 16) + "…" : "-");

// gateApprovals({gate, config, toolName, toolInput, target?, requirements,
// now?, env?, fetchImpl?, rpcId?}) -> {
//   required: true, outcome: "ALLOW"|"DENY", code, mode, message,
//   request: {admission_request_hash, arguments_hash, server_id, tool_name} | null,
//   requirements: [{constraint_id, policy, source, status, code, approvals}],
//   consumed: [{approval_id, envelope_hash}], pending?, hosted?, refusal? }
export async function gateApprovals({ gate, config, toolName, toolInput, target = null, requirements, now = Date.now, env = process.env, fetchImpl = globalThis.fetch, rpcId = null, cwd = null }) {
  const nowMs = typeof now === "function" ? now() : now;
  const mode = config.hosted ? "hosted" : "local";
  const base = { required: true, mode, request: null, requirements: requirements.map((r) => ({ constraint_id: r.constraint_id, policy: r.policy, source: r.source, status: "NOT_CHECKED", code: "", approvals: [] })), consumed: [] };
  const deny = (code, message, extra = {}) => ({ ...base, outcome: "DENY", code, message, ...extra });
  let tgt;
  let built;
  try {
    tgt = gateTarget(toolName, config, target);
    built = buildLocalRequest(config, tgt, toolInput, { cwd, ...(config.hosted ? { evidenceRefs: config.hosted.evidenceRefs, proofRefs: config.hosted.proofRefs } : {}) });
  } catch (err) {
    const code = err instanceof GateError ? err.code : GATE_CODE.APPROVALS_UNAVAILABLE;
    return deny(code, `this call needs a signed approval, and it cannot be named for one: ${err.message}`);
  }
  base.request = { admission_request_hash: built.requestHash, arguments_hash: built.argumentsHash, server_id: tgt.server_id, tool_name: tgt.tool_name };
  const where = built.context ? ` in ${JSON.stringify(built.context.cwd)}` : "";
  const hashes = `[admission_request_hash ${short(built.requestHash)} arguments_hash ${short(built.argumentsHash)}${built.context ? " cwd bound" : ""}]`;
  const what = requirements.map((r) => `${r.constraint_id} (${r.source}, policy ${r.policy.policy_id}@${r.policy.policy_version} rule ${r.policy.rule_id})`).join("; ");

  const pendingFor = (reqs) => {
    try {
      const pending = writePending(config, built, reqs);
      return { pending: { dir: pending.dir, commands: reqs.map((r) => approveCommand(config, pending, r, built)) } };
    } catch (err) {
      return { pending: { error: String(err?.message ?? err).slice(0, 200), commands: [] } };
    }
  };

  if (mode === "hosted") {
    let receipt;
    try {
      const attached = readInbox(config, built.requestHash).filter((a) => a.decision === "APPROVE" || a.decision === "REJECT").map((a) => JSON.parse(a.raw));
      receipt = await submitAdmission({ hosted: config.hosted, tenantId: config.tenantId, envelope: built.envelope, approvals: attached, env, fetchImpl });
    } catch (err) {
      const code = err instanceof HostedError || err instanceof GateError ? err.code : HOSTED_CODE.UNAVAILABLE;
      return deny(code, `this call needs approval through the Intentrax engine, which could not decide it (${err.message}); refused (fail closed) ${hashes}`);
    }
    // The clock again after the network call: an admission that expired in
    // transit never reaches the tool.
    const afterMs = typeof now === "function" ? now() : nowMs;
    const out = hostedOutcome(receipt, { tenantId: config.tenantId, requestHash: built.requestHash, target: tgt, outgoingArguments: built.envelope.arguments, nowMs: afterMs, rpcId });
    const hosted = { receipt: out.receipt_summary ?? null, approval_request: out.approval_request ?? null };
    if (out.outcome === "ALLOW") {
      // ADMITTED alone is not enough: under RECORD_ONLY, or with no
      // REQUIRE_APPROVAL rule for this call, the engine admits without any
      // approval. Allow only when the engine held this exact request for
      // approval first, or a valid local approval covers it.
      let note = "the engine held it for approval first";
      if (!existsSync(join(config.pending, built.requestHash, ENGINE_PENDING_MARKER))) {
        let local;
        try {
          local = checkAndConsume({ config, call: { requestHash: built.requestHash, argumentsHash: built.argumentsHash }, requirements, gate, now: afterMs });
        } catch (err) {
          return deny(err?.code ?? GATE_CODE.APPROVALS_UNAVAILABLE, `the engine admitted this call without an approval step, and the local approvals could not be checked (${err?.message ?? err}); refused (fail closed) ${hashes}`, { hosted });
        }
        if (local.outcome !== "ALLOW") {
          return { ...deny(ADMITTED_WITHOUT_APPROVAL, `the engine admitted this call without an approval step (its policy does not ask for one here, or it records only), and no valid signed approval covers it (${local.code}); refused ${hashes}`, { hosted }), ...pendingFor(requirements) };
        }
        note = "a local signed approval covers it";
      }
      // The engine's decision record is used once at this gate.
      const aep = out.receipt_summary.aep_hash;
      let used;
      try {
        used = withLedger(config.ledger, (state) => {
          if (state.consumed.has(consumedKey(gate, "engine-record:" + aep))) return true;
          appendConsumed(config.ledger, state, [{ gate, approval_id: "engine-record:" + aep, envelope_hash: aep, admission_request_hash: built.requestHash, arguments_hash: built.argumentsHash, constraint_id: "engine" }], new Date(afterMs).toISOString());
          return false;
        });
      } catch (err) {
        return deny(err?.code ?? GATE_CODE.APPROVALS_UNAVAILABLE, `the consumed-approval ledger cannot be used (${err?.message ?? err}); refused (fail closed) ${hashes}`, { hosted });
      }
      if (used) return deny(GATE_CODE.APPROVAL_CONSUMED, `the engine's admission record ${aep.slice(0, 16)}… was already used at this gate (single use); refused ${hashes}`, { hosted });
      return { ...base, outcome: "ALLOW", code: out.code, message: `${out.detail}; ${note}`, hosted };
    }
    if (out.code === HOSTED_CODE.PENDING) {
      // The engine's approval request names what the approver signs.
      const ar = out.approval_request;
      const engineReq = ar?.constraint_id && ar?.policy ? [{ constraint_id: ar.constraint_id, policy: ar.policy, source: "engine" }] : [];
      const p = pendingFor(engineReq);
      try {
        writeFileSync(join(config.pending, built.requestHash, ENGINE_PENDING_MARKER), JSON.stringify({ approval_request_id: ar?.approval_request_id ?? null, seen_at: new Date(nowMs).toISOString() }) + "\n", { mode: 0o600 });
      } catch {
        // without the marker a later ADMITTED needs a local approval: stricter
      }
      const url = out.approval_request?.approve_url;
      const how = url ? `A person approves it in the Intentrax console: ${url}` : "A person approves it in the Intentrax console (approvals inbox)";
      const cli = p.pending.commands.length ? `, or with: ${p.pending.commands[0]}` : "";
      return { ...base, outcome: "DENY", code: out.code, message: `this call needs a signed approval (${out.approval_request?.constraint_id ?? "approval required"}); the engine holds it as PENDING_APPROVAL. ${how}${cli}. Then retry the same call. ${hashes}`, hosted, ...p };
    }
    return { ...base, outcome: "DENY", code: out.code, message: `${out.detail}; refused ${hashes}`, hosted, ...(out.refusal ? { refusal: out.refusal } : {}) };
  }

  let result;
  try {
    result = checkAndConsume({ config, call: { requestHash: built.requestHash, argumentsHash: built.argumentsHash }, requirements, gate, now: nowMs });
  } catch (err) {
    const code = err instanceof GateError || err?.code === "APPROVAL_LEDGER_BROKEN" ? err.code : GATE_CODE.APPROVALS_UNAVAILABLE;
    return deny(code, `this call needs a signed approval, and the approvals could not be checked (${err?.message ?? err}); refused (fail closed) ${hashes}`);
  }
  const reqs = result.results.map((r) => ({ constraint_id: r.constraint_id, policy: r.policy, source: r.source, status: r.status, code: r.code, detail: r.detail, approvals: r.approvals }));
  if (result.outcome === "ALLOW") {
    const who = result.results.flatMap((r) => r.approvals.map((a) => `${a.approval_id} by ${a.principal_id}`)).join(", ");
    return { ...base, requirements: reqs, outcome: "ALLOW", code: result.code, message: `approved: ${who} (counted once, single use) ${hashes}`, consumed: result.consumed.map((e) => ({ approval_id: e.approval_id, envelope_hash: e.envelope_hash, seq: e.seq })) };
  }
  if (result.code === GATE_CODE.APPROVAL_REJECTED) {
    const r = result.results.find((x) => x.status === GATE_CODE.APPROVAL_REJECTED);
    return { ...base, requirements: reqs, outcome: "DENY", code: result.code, message: `an approver rejected this exact call (${r.detail}); refused ${hashes}` };
  }
  const needing = result.results.filter((r) => r.status !== GATE_CODE.APPROVED);
  const p = pendingFor(needing);
  const first = needing[0];
  const why = {
    [GATE_CODE.APPROVAL_MISSING]: "no signed approval for this exact call (an approval covers one exact set of arguments)",
    [GATE_CODE.APPROVAL_CONSUMED]: "its approval was already used (approvals are single use)",
    [GATE_CODE.QUORUM_NOT_MET]: "more approvers must approve it (the approver set's min_approvals)",
    [GATE_CODE.APPROVAL_INVALID]: `the approval for it does not verify (${first.code}: ${first.detail})`,
  }[result.code] ?? result.code;
  const cmds = p.pending.commands.length ? ` A person approves it outside the agent with: ${p.pending.commands.join(" ; and ")} . Then retry the same call.` : "";
  return { ...base, requirements: reqs, outcome: "DENY", code: result.code, message: `this call${where} needs a signed approval for ${what}: ${why}.${cmds} ${hashes}`, ...p };
}
