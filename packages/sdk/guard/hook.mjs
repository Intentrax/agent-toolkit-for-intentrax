#!/usr/bin/env node
// Claude Code PreToolUse hook for `intentrax guard`.
//
// `guard claude-code` copies this file and the modules it needs into
// <project>/.intentrax/guard/runtime/ and registers
//   node "$CLAUDE_PROJECT_DIR/.intentrax/guard/runtime/guard/hook.mjs"
// as a PreToolUse command hook (matcher "*").
//
// Contract (Claude Code hooks): the tool call arrives as JSON on stdin.
//   block -> stdout {"hookSpecificOutput":{"hookEventName":"PreToolUse",
//            "permissionDecision":"deny","permissionDecisionReason":...}}
//   ask   -> the same with "ask" (Claude Code asks the user)
//   allow -> no output, exit 0: no objection, and Claude Code's own
//            permission rules and modes apply unchanged (the guard never
//            auto-approves anything)
// Every decision is appended to .intentrax/guard/records.jsonl (local, signed
// with a local key, NOT trust-bearing).
//
// Fails closed. If the input cannot be read or the call cannot be classified,
// it exits 2: Claude Code treats that as a block and shows stderr to Claude.
// Other modules load through dynamic import inside the try, so a missing or
// broken runtime file also exits 2 and does not fail open (a non-2 crash would
// let the call through). If the record cannot be written, a block or ask still
// stands. An allow still passes, with a warning on stderr.
//
// Approvals mode (T4, gate/README.md): with .intentrax/guard/approvals.json,
// a call the project marks approval-required is denied unless a valid signed
// intentrax.approval/0.1 covers its exact arguments_hash (spec 01 §4, over
// tool_input, parsed strictly). The output contract is unchanged: an approved
// call gets no decision, so Claude Code's own rules still apply.

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const HOOK_EVENT = "PreToolUse";
const FAIL_CLOSED_EXIT = 2;

export function hookOutput(decision, seq) {
  if (decision.verdict === "allow") return null;
  const where = seq ? ` [intentrax guard: local record #${seq}, not trust-bearing]` : " [intentrax guard]";
  const prefix = decision.verdict === "block" ? "Blocked by intentrax guard: " : "intentrax guard asks: ";
  return {
    hookSpecificOutput: {
      hookEventName: HOOK_EVENT,
      permissionDecision: decision.verdict === "block" ? "deny" : "ask",
      permissionDecisionReason: `${prefix}${decision.reason} (rule ${decision.rule})${where}`,
    },
  };
}

// The runtime lives at <guardDir>/runtime/guard/hook.mjs; in the SDK package
// (tests, `guard test`) the caller passes guardDir explicitly.
export function defaultGuardDir() {
  return resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
}

// Approvals mode (gate/, opt-in): present only when the project has
// .intentrax/guard/approvals.json. Without that file nothing changes.
export const APPROVALS_CONFIG_REL = ".intentrax/guard/approvals.json";

// loadApprovals -> null (mode off) | {gate, config} | {error}
async function loadApprovals(projectDir, importGate) {
  if (!existsSync(join(projectDir, APPROVALS_CONFIG_REL))) return null;
  let gate;
  try {
    gate = await importGate();
  } catch {
    return { error: "this guard runtime has no approvals module (reinstall the guard with an SDK that includes gate/)" };
  }
  try {
    return { gate, config: gate.loadApprovalsConfig(projectDir) };
  } catch (e) {
    return { error: String(e?.message ?? e).slice(0, 300) };
  }
}

// The approval step. A call the project marks approval-required (a pack that
// asks for a REQUIRE_APPROVAL constraint, or a `require.rules` match) runs
// only with a valid signed approval for that exact call (gate/README.md).
// Blocks stay blocks: an approval never lifts one. Every error refuses.
async function applyApprovals({ approvals, decision, input, rawInput, classify, opts, packOut, packPolicy, projectDir, now, env, fetchImpl, splitCommand, SHELL_TOOLS, WRITE_TOOLS }) {
  const toolName = input.tool_name;
  const consequential = SHELL_TOOLS.has(toolName) || WRITE_TOOLS.has(toolName) || toolName.startsWith("mcp__");
  const refuse = (rule, reason, approval) => ({
    decision: { ...decision, verdict: "block", rule, reason },
    approval,
  });
  if (approvals.error) {
    if (decision.verdict === "block" || !consequential) return { decision, approval: { mode: "unavailable", status: "APPROVALS_UNAVAILABLE", detail: approvals.error } };
    return refuse("approvals-unavailable", `the approvals config (${APPROVALS_CONFIG_REL}) cannot be applied (${approvals.error}), so every shell, write and MCP call is refused until it is fixed (fail closed)`, { mode: "unavailable", status: "APPROVALS_UNAVAILABLE", detail: approvals.error });
  }
  if (decision.verdict === "block") return { decision, approval: null };
  const { gate, config } = approvals;
  const mode = config.hosted ? "hosted" : "local";
  // Pack approvals are on but the pack policy cannot be applied: which calls
  // need an approval is unknown, so consequential calls are refused (the
  // guard alone would only ask).
  if (config.requirePacks && packPolicy?.degraded && consequential) {
    return refuse("approvals-unavailable", `the pack policy (.intentrax/policy.jsonc) cannot be applied (${String(packPolicy.reason ?? "unknown error").slice(0, 200)}), so in approvals mode every shell, write and MCP call is refused until it is fixed (fail closed)`, { mode, status: "APPROVALS_UNAVAILABLE" });
  }
  // The exact input, parsed strictly (duplicate member names refused, spec 01 §4.1).
  let toolInput = null;
  let strictError = "";
  try {
    const { PROFILE_ANY, parseJson } = await import("../envelope/index.mjs");
    const strict = rawInput === undefined ? input : parseJson(rawInput, PROFILE_ANY);
    toolInput = strict && typeof strict.tool_input === "object" && strict.tool_input !== null && !Array.isArray(strict.tool_input) ? strict.tool_input : {};
  } catch (e) {
    strictError = e?.message ?? String(e);
  }
  let requirements;
  try {
    requirements = gate.requirementsFor({ config, toolName, toolInput: toolInput ?? input.tool_input ?? {}, packOutcome: packOut, packPolicies: packPolicy?.policies ?? new Map(), projectDir, splitCommand });
  } catch (e) {
    return refuse("approvals-unavailable", `this call may need a signed approval, and its requirement cannot be read (${String(e?.message ?? e).slice(0, 200)}); refused (fail closed)`, { mode, status: "APPROVALS_UNAVAILABLE" });
  }
  if (requirements.length === 0) return { decision, approval: null };
  if (toolInput === null) {
    return refuse("approval-required", `this call needs a signed approval, and its input cannot be hashed (ARGUMENTS_NOT_CANONICALISABLE: ${String(strictError).slice(0, 160)})`, { mode, status: "ARGUMENTS_NOT_CANONICALISABLE" });
  }
  // Claude Code's own tools (Bash, Write, ...) bind the working directory into
  // the approval request (gate/README.md), so an approval for `make release`
  // in one folder never covers it in another. The hook input's cwd is the
  // folder the tool runs in; without one, the project folder.
  const cwd = typeof input.cwd === "string" && input.cwd !== "" ? input.cwd : (projectDir ?? null);
  const res = await gate.gateApprovals({ gate: "guard", config, toolName, toolInput, requirements, now: now ?? Date.now, env, fetchImpl, cwd });
  const approval = {
    mode,
    status: res.code,
    outcome: res.outcome,
    ...(res.request ?? {}),
    requirements: res.requirements.map((r) => ({ constraint_id: r.constraint_id, source: r.source, policy_id: r.policy.policy_id, rule_id: r.policy.rule_id, status: r.status, code: r.code, approval_ids: (r.approvals ?? []).map((a) => a.approval_id) })),
    consumed: res.consumed ?? [],
    ...(res.hosted ? { hosted: res.hosted } : {}),
  };
  if (res.outcome !== "ALLOW") return refuse("approval-required", res.message, approval);
  // Approved: the approval satisfies exactly the approval requirement. Packs
  // whose ask it answers drop out (no opinion); every other verdict, built-in
  // asks included, applies as before.
  const rerun = { ...opts };
  if (packOut) {
    const rank = { none: 0, allow: 1, ask: 2, block: 3 };
    const results = packOut.results.map((r) => (r.decision === "ask" ? { ...r, decision: "none", approved: true } : r));
    let d = "none";
    for (const r of results) if (rank[r.decision] > rank[d]) d = r.decision;
    const deciding = results.filter((r) => r.decision === d);
    rerun.evaluatePacks = () => ({ ...packOut, decision: d, results, reason: deciding.length ? deciding.map((r) => r.reason).join(" | ") : "approved by a signed approval" });
  }
  const after = classify(input, rerun);
  if (after.verdict === "allow") return { decision: { ...after, rule: "approval-verified", reason: res.message }, approval };
  return { decision: after, approval };
}

// decide(input, { guardDir, projectDir }) -> { decision, record, recordError }
export async function decide(input, { guardDir, projectDir, now, importPacks, importGate = () => import("../gate/index.mjs"), rawInput, env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const { classifyToolCall, protectedSet, SHELL_TOOLS, WRITE_TOOLS } = await import("./classify.mjs");
  const { loadGuardPolicy, loadPackPolicy, packOptions } = await import("./policy.mjs");
  const { appendRecord } = await import("./records.mjs");
  const { summarize, argumentsHash } = await import("./summary.mjs");
  const { splitCommandLine } = await import("./shell.mjs");

  const { policy, warnings } = loadGuardPolicy(projectDir);
  const packPolicy = await loadPackPolicy(projectDir, importPacks ? { importPacks } : undefined);
  if (packPolicy) warnings.push(...packPolicy.warnings);
  const approvals = await loadApprovals(projectDir, importGate);
  if (approvals?.error) warnings.push(`${APPROVALS_CONFIG_REL}: ${approvals.error}`);
  const opts = { ...packOptions(packPolicy, policy, projectDir, protectedSet), approvalsMode: approvals !== null };
  let packOut = null;
  if (approvals && typeof opts.evaluatePacks === "function") {
    const evaluate = opts.evaluatePacks;
    opts.evaluatePacks = (call) => (packOut = evaluate(call));
  }
  let decision = classifyToolCall(input, opts);
  let approval = null;
  if (approvals) {
    ({ decision, approval } = await applyApprovals({ approvals, decision, input, rawInput, classify: classifyToolCall, opts, packOut, packPolicy, projectDir, now, env, fetchImpl, splitCommand: splitCommandLine, SHELL_TOOLS, WRITE_TOOLS }));
  }
  let record = null;
  let recordError = null;
  try {
    const args = argumentsHash(input.tool_input ?? {});
    record = appendRecord(guardDir, {
      source: "claude-code.PreToolUse",
      session_id: typeof input.session_id === "string" ? input.session_id.slice(0, 200) : null,
      tool_use_id: typeof input.tool_use_id === "string" ? input.tool_use_id.slice(0, 200) : null,
      tool_name: String(input.tool_name).slice(0, 200),
      arguments_hash: args.hash,
      arguments_hash_rule: args.rule,
      summary: summarize(input),
      decision: {
        verdict: decision.verdict,
        category: decision.category,
        rule: decision.rule,
        reason: decision.reason,
        builtin_verdict: decision.builtin.verdict,
        policy_name: policy.name,
        policy_source: policy.source,
        policy_hash: policy.hash,
        ...(packPolicy ? { pack_policy_source: packPolicy.source, pack_policy_applied: typeof packPolicy.evaluate === "function" } : {}),
        ...(decision.packs ? { packs: decision.packs } : {}),
        ...(approval ? { approval } : {}),
      },
      hook_output: decision.verdict === "allow" ? "none" : decision.verdict === "block" ? "deny" : "ask",
    }, now ? { now } : undefined);
  } catch (e) {
    recordError = e;
  }
  return { decision, record, recordError, warnings };
}

export async function runHook({ stdinText, guardDir = defaultGuardDir(), projectDir, out = (s) => process.stdout.write(s), err = (s) => process.stderr.write(s), now, importPacks, importGate, env, fetchImpl } = {}) {
  // The project is the directory that holds .intentrax/guard, wherever the
  // agent has cd'ed to.
  const project = projectDir ?? resolve(guardDir, "..", "..");
  let input;
  try {
    input = JSON.parse(stdinText);
    if (!input || typeof input !== "object" || typeof input.tool_name !== "string") throw new Error("missing tool_name");
  } catch (e) {
    err(`intentrax guard: could not read the PreToolUse input (${e.message}); failing closed.\n`);
    return FAIL_CLOSED_EXIT;
  }
  let result;
  try {
    result = await decide(input, { guardDir, projectDir: project, now, importPacks, importGate, rawInput: stdinText, env, fetchImpl });
  } catch (e) {
    err(`intentrax guard: could not classify ${String(input.tool_name).slice(0, 80)} (${e?.message ?? e}); failing closed. Run \`npx @intentrax/sdk guard status\`.\n`);
    return FAIL_CLOSED_EXIT;
  }
  const { decision, record, recordError, warnings } = result;
  for (const w of warnings) err(`intentrax guard: policy warning: ${w}\n`);
  if (recordError) err(`intentrax guard: could not write the local record (${recordError.message}); the ${decision.verdict} decision still applies.\n`);
  const output = hookOutput(decision, record?.seq);
  if (output) out(JSON.stringify(output) + "\n");
  return 0;
}

function invokedDirectly() {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const failClosed = (e) => {
    try {
      process.stderr.write(`intentrax guard: internal error (${e?.message ?? e}); failing closed.\n`);
    } finally {
      process.exit(FAIL_CLOSED_EXIT);
    }
  };
  process.on("uncaughtException", failClosed);
  process.on("unhandledRejection", failClosed);
  let stdinText = "";
  try {
    stdinText = readFileSync(0, "utf8");
  } catch (e) {
    failClosed(e);
  }
  runHook({ stdinText }).then((code) => {
    process.exitCode = code;
  }, failClosed);
}
