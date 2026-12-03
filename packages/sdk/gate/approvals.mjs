// Approvals mode for the gates we ship (`intentrax guard`, `intentrax mcp
// proxy`): a call that the project marks approval-required runs only with a
// valid, signed `intentrax.approval/0.1` envelope for that exact call.
//
// Specs: docs/architecture/specs/01-admission-request-v1.1.md (§3.2 request
// hash, §4.1 arguments_hash, §4.3 execute-time re-check) and
// 02-approval-record.md (§2 approver set, §4.1 per-approval conditions, §2.1
// human-only approvers). Approved 2026-11-21, amended 2026-11-22.
//
// What "valid" means here is exactly what the offline verifier checks for a
// sealed record (preapproval/approvals.mjs, port of the Go verifier), with the
// gate's clock as decided_at:
//   - signature under an APPROVER key registered in the tenant key directory
//     for a HUMAN principal (directory trusted by a pinned head or a pinned
//     TENANT_KEY_DIRECTORY key), or an INTENTRAX_ATTESTED_OIDC approval under
//     a pinned APPROVAL_SERVICE key;
//   - subject.admission_request_hash and subject.arguments_hash equal this
//     call's, subject.constraint_id and subject.policy equal the requirement;
//   - approved_at <= now + 60 s, now < not_after, validity <= 24 h, strict
//     timestamps, single_use true;
//   - the approver set in force at the directory head names the approver,
//     lets them use that identity method and key, and covers the constraint
//     and policy (may_approve); quorum of distinct principals (min_approvals).
// The gate adds what only a gate can check:
//   - the signing key is not revoked or retired, and inside its window, NOW
//     (a key revoked after it signed stops its pending approvals here);
//   - single use: the approval was not already counted by this gate (the
//     consumed-approval ledger, gate/ledger.mjs);
//   - rejection wins: one valid REJECT refuses the call.
// No cryptography lives in this file: envelopes, the directory and the
// approver set are checked by envelope/ and preapproval/.
//
// The local admission request. The approval signs an admission_request_hash
// (spec 01 §3.2). Without a hosted engine there is no request on the wire, so
// the gate derives a deterministic v1.1 envelope from the call: the same call
// always gives the same hash, and the human approver signs that request with
// `intentrax approve`, which recomputes both hashes from the files the gate
// writes for it.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { PROFILE_ANY, PURPOSE, digest, parseJson, parseTime, pinnedKeys } from "../envelope/index.mjs";
import { ENVELOPE_V11_SCHEMA_VERSION, admissionRequestHash, argumentsHash } from "../approve/approve.mjs";
import { APPROVAL_CODE, APPROVAL_EVIDENCE, approvalEvidenceHash, checkApprovalEvidence, decodeApproval } from "../preapproval/approvals.mjs";
import { parseDirectoryDocument, selfAssertedDirectoryKeys } from "../preapproval/directory.mjs";
import { POLICY_BINDING_PROFILE_V12 } from "../preapproval/policy-binding.mjs";
import { pathGlob, toolGlob } from "../guard/policy.mjs";
import { appendConsumed, consumedKey, withLedger } from "./ledger.mjs";

export const APPROVALS_SCHEMA = "intentrax.gate.approvals/v0.1";
export const GATE_HOME_REL = ".intentrax/guard";
export const APPROVALS_CONFIG_REL = ".intentrax/guard/approvals.json";
export const DEFAULT_PATHS = Object.freeze({
  inbox: ".intentrax/guard/approvals/inbox",
  pending: ".intentrax/guard/approvals/pending",
  ledger: ".intentrax/guard/approvals-consumed.jsonl",
});
export const LOCAL_CLIENT_ID = "intentrax-gate.local";
export const BUILTIN_SERVER_ID = "local.claude-code/builtin";
export const MCP_SERVER_NAMESPACE = "local.mcp";
export const LOCAL_POLICY = Object.freeze({ policy_id: "local.guard.approvals", policy_version: "1" });
export const DEFAULT_CONSTRAINT = "constraint.operator-review";
export const RULES_POLICY_DOMAIN = "INTENTRAX_GATE_APPROVAL_RULES_V0_1";
export const IDEMPOTENCY_PREFIX = "intentrax.gate.local_request/v0.1\n";
export const CWD_PREFIX = "intentrax.gate.cwd/v0.1\n";

// Outcome codes. Each refusal says which one.
export const GATE_CODE = Object.freeze({
  APPROVED: "APPROVED",
  APPROVAL_MISSING: "APPROVAL_MISSING",
  APPROVAL_INVALID: "APPROVAL_INVALID",
  APPROVAL_REJECTED: "APPROVAL_REJECTED",
  APPROVAL_CONSUMED: "APPROVAL_ALREADY_USED",
  QUORUM_NOT_MET: "APPROVAL_QUORUM_NOT_MET",
  APPROVALS_UNAVAILABLE: "APPROVALS_UNAVAILABLE",
  ARGUMENTS_NOT_CANONICALISABLE: "ARGUMENTS_NOT_CANONICALISABLE",
  TOOL_NAME_INVALID: "TOOL_NAME_INVALID",
  KEY_REVOKED: "APPROVER_KEY_REVOKED",
  KEY_RETIRED: "APPROVER_KEY_RETIRED",
  KEY_NOT_VALID: "APPROVER_KEY_NOT_VALID_NOW",
});

const MAX_INBOX_FILES = 256;
const MAX_APPROVAL_BYTES = 64 * 1024;
const MAX_TRUST_FILE_BYTES = 4 * 1024 * 1024;
const MAX_CANDIDATES = 16; // the verifier's evidence pool cap (preapproval/approvals.mjs)
const HEX64 = /^[0-9a-f]{64}$/;
const TENANT_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const SERVER_NAME = /^[A-Za-z0-9._-]{1,128}$/;
const NAMESPACE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const CONSTRAINT_ID = /^constraint\.[a-z0-9.-]+$/;
const RULE_ID = /^[A-Za-z0-9._-]{1,80}$/;

export class GateError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "GateError";
    this.code = code;
  }
}
const refuse = (code, message) => {
  throw new GateError(code, message);
};

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");

export function validServerId(id) {
  if (typeof id !== "string" || id.length > 200) return false;
  const i = id.indexOf("/");
  if (i <= 0 || i === id.length - 1) return false;
  return NAMESPACE.test(id.slice(0, i)) && SERVER_NAME.test(id.slice(i + 1));
}

// ---------------------------------------------------------------- config

// Every path in the config must stay inside .intentrax/guard/, which the
// guard blocks the agent from changing. A trust file the agent could edit
// would let it pin its own approver.
function guardPath(projectDir, rel, where) {
  if (typeof rel !== "string" || rel === "") refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be a path`);
  const home = resolve(projectDir, GATE_HOME_REL);
  const abs = resolve(projectDir, rel);
  const inside = (root, p) => {
    const r = relative(root, p);
    return r !== "" && !r.startsWith("..") && !isAbsolute(r);
  };
  if (!inside(home, abs)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} (${rel}) must be inside ${GATE_HOME_REL}/, which the guard protects from the agent`);
  // Where it really lands: no symlink out of the protected folder.
  let existing = abs;
  while (!existsSync(existing) && dirname(existing) !== existing) existing = dirname(existing);
  try {
    const realHome = existsSync(home) ? realpathSync(home) : home;
    const real = realpathSync(existing);
    if (real !== realHome && !inside(realHome, real)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} (${rel}) resolves outside ${GATE_HOME_REL}/`);
  } catch (err) {
    if (err instanceof GateError) throw err;
  }
  return abs;
}

function pathList(projectDir, value, where) {
  const list = typeof value === "string" ? [value] : value;
  if (!Array.isArray(list) || list.length === 0) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be a path or a non-empty list of paths`);
  return list.map((p, i) => guardPath(projectDir, p, `${where}[${i}]`));
}

function onlyMembers(obj, allowed, where) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}: unknown member ${JSON.stringify(k)}`);
}

function pinnedKeyList(list, purpose, where) {
  if (list === undefined) return null;
  if (!Array.isArray(list) || list.length === 0) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be a non-empty list`);
  const keys = list.map((k, i) => {
    const at = `${where}[${i}]`;
    if (!isObject(k)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at} must be an object`);
    onlyMembers(k, ["key_id", "key_version", "public_key_hex", "valid_from", "valid_until", "revoked_at", "revocation_reason"], at);
    if (typeof k.key_id !== "string" || k.key_id === "" || typeof k.key_version !== "string" || k.key_version === "" || typeof k.public_key_hex !== "string" || !HEX64.test(k.public_key_hex)) {
      refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at} needs key_id, key_version and a 64-hex public_key_hex`);
    }
    return { keyId: k.key_id, keyVersion: k.key_version, publicKeyHex: k.public_key_hex, purpose, validFrom: k.valid_from, validUntil: k.valid_until, revokedAt: k.revoked_at, revocationReason: k.revocation_reason ?? "" };
  });
  try {
    return pinnedKeys(keys);
  } catch (err) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}: ${err.message}`);
  }
}

function compileRegex(src, where) {
  if (typeof src !== "string" || src.length === 0 || src.length > 2000) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be a non-empty regex string (max 2000 chars)`);
  try {
    return new RegExp(src, "i");
  } catch (err) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} is not a valid regex: ${err.message}`);
  }
}

function compileRules(rules, where) {
  if (rules === undefined) return [];
  if (!Array.isArray(rules) || rules.length > 500) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be a list of at most 500 rules`);
  const seen = new Set();
  return rules.map((r, i) => {
    const at = `${where}[${i}]`;
    if (!isObject(r)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at} must be an object`);
    onlyMembers(r, ["id", "tools", "command_regex", "path_glob", "input_regex", "constraint_id", "reason"], at);
    if (typeof r.id !== "string" || !RULE_ID.test(r.id)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.id must match [A-Za-z0-9._-]{1,80}`);
    if (seen.has(r.id)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.id ${r.id} is used twice`);
    seen.add(r.id);
    if (!Array.isArray(r.tools) || r.tools.length === 0 || !r.tools.every((t) => typeof t === "string" && t !== "")) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.tools must be a non-empty list of tool names or * globs`);
    const constraintId = r.constraint_id ?? DEFAULT_CONSTRAINT;
    if (typeof constraintId !== "string" || !CONSTRAINT_ID.test(constraintId)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.constraint_id must look like constraint.<name>`);
    const rule = { id: r.id, constraintId, reason: typeof r.reason === "string" ? r.reason.slice(0, 300) : `approval rule ${r.id}`, tools: r.tools.map(toolGlob), command: null, paths: null, input: null };
    if (r.command_regex !== undefined) rule.command = compileRegex(r.command_regex, `${at}.command_regex`);
    if (r.path_glob !== undefined) {
      const globs = typeof r.path_glob === "string" ? [r.path_glob] : r.path_glob;
      if (!Array.isArray(globs) || globs.length === 0 || !globs.every((g) => typeof g === "string" && g)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.path_glob must be a string or a list of strings`);
      rule.paths = globs.map(pathGlob);
    }
    if (r.input_regex !== undefined) {
      if (!isObject(r.input_regex) || Object.keys(r.input_regex).length === 0) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${at}.input_regex must be an object of field -> regex`);
      rule.input = Object.entries(r.input_regex).map(([field, src]) => [field, compileRegex(src, `${at}.input_regex.${field}`)]);
    }
    return Object.freeze(rule);
  });
}

function normalizeHosted(h, where) {
  if (h === undefined) return null;
  if (!isObject(h)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where} must be an object`);
  onlyMembers(h, ["enabled", "api_base", "api_key_env", "timeout_ms", "evidence_refs", "proof_refs"], where);
  if (h.enabled !== true) return null;
  const base = typeof h.api_base === "string" ? h.api_base.replace(/\/+$/, "") : "https://api.intentrax.com";
  let url;
  try {
    url = new URL(base);
  } catch {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}.api_base is not a URL`);
  }
  const loopback = url.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
  if ((url.protocol !== "https:" && !loopback) || url.username || url.password || url.search || url.hash) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}.api_base must be https:// (or a loopback http:// for tests), with no credentials, query or fragment`);
  }
  const keyEnv = h.api_key_env ?? "INTENTRAX_API_KEY";
  if (typeof keyEnv !== "string" || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(keyEnv)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}.api_key_env must name an environment variable`);
  const timeout = h.timeout_ms ?? 10_000;
  if (!Number.isSafeInteger(timeout) || timeout < 100 || timeout > 25_000) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}.timeout_ms must be 100..25000 (the hook has 30 s)`);
  const refs = (list, name) => {
    if (list === undefined) return null;
    if (!Array.isArray(list) || list.length === 0 || !list.every((r) => typeof r === "string" && /^sha256:[0-9a-f]{64}$/.test(r))) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${where}.${name} must be a non-empty list of sha256: refs`);
    return [...list];
  };
  return Object.freeze({ apiBase: base, apiKeyEnv: keyEnv, timeoutMs: timeout, evidenceRefs: refs(h.evidence_refs, "evidence_refs"), proofRefs: refs(h.proof_refs, "proof_refs") });
}

// normalizeApprovalsConfig(doc, projectDir) -> frozen config. Throws
// GateError(APPROVALS_UNAVAILABLE) on any problem: a malformed config is never
// half-applied.
export function normalizeApprovalsConfig(doc, projectDir) {
  if (!isObject(doc)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "the approvals config must be a JSON object");
  onlyMembers(doc, ["schema", "tenant_id", "trust", "require", "policy", "servers", "client_id", "inbox", "pending", "ledger", "hosted"], "approvals config");
  if (doc.schema !== APPROVALS_SCHEMA) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `schema must be ${APPROVALS_SCHEMA}`);
  if (typeof doc.tenant_id !== "string" || !TENANT_ID.test(doc.tenant_id)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "tenant_id must match [A-Za-z0-9._:-]{1,128}");

  const t = doc.trust;
  if (!isObject(t)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "trust is required");
  onlyMembers(t, ["directory", "pinned_directory_heads", "directory_keys", "approver_sets", "approval_service_keys"], "trust");
  const heads = t.pinned_directory_heads ?? [];
  if (!Array.isArray(heads) || !heads.every((h) => typeof h === "string" && HEX64.test(h))) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "trust.pinned_directory_heads must be a list of 64-hex heads");
  const directoryKeys = pinnedKeyList(t.directory_keys, PURPOSE.TENANT_KEY_DIRECTORY, "trust.directory_keys");
  if (heads.length === 0 && !directoryKeys) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "trust needs pinned_directory_heads or directory_keys: approver keys are trusted only through a directory you pinned");
  const trust = Object.freeze({
    directories: pathList(projectDir, t.directory, "trust.directory"),
    approverSets: pathList(projectDir, t.approver_sets, "trust.approver_sets"),
    pinnedDirectoryHeads: Object.freeze([...heads]),
    directoryKeys,
    approvalServiceKeys: pinnedKeyList(t.approval_service_keys, PURPOSE.APPROVAL_SERVICE, "trust.approval_service_keys"),
  });

  const req = doc.require ?? {};
  if (!isObject(req)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "require must be an object");
  onlyMembers(req, ["packs", "rules"], "require");
  if (req.packs !== undefined && typeof req.packs !== "boolean") refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "require.packs must be true or false");
  const rules = compileRules(req.rules, "require.rules");

  const pol = doc.policy ?? {};
  if (!isObject(pol)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "policy must be an object");
  onlyMembers(pol, ["policy_id", "policy_version"], "policy");
  const policyId = pol.policy_id ?? LOCAL_POLICY.policy_id;
  const policyVersion = pol.policy_version ?? LOCAL_POLICY.policy_version;
  if (typeof policyId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(policyId) || typeof policyVersion !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(policyVersion)) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "policy.policy_id and policy.policy_version must be short ids");
  }

  const servers = doc.servers ?? {};
  if (!isObject(servers)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "servers must map MCP server names to server ids");
  for (const [name, id] of Object.entries(servers)) {
    if (!validServerId(id)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `servers.${name} must be a <reverse-DNS namespace>/<name> server id (spec 01 §5)`);
  }
  const clientId = doc.client_id ?? LOCAL_CLIENT_ID;
  if (typeof clientId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(clientId)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "client_id must match [A-Za-z0-9._:-]{1,128}");

  return Object.freeze({
    tenantId: doc.tenant_id,
    trust,
    requirePacks: req.packs !== false,
    rules: Object.freeze(rules),
    rulesPolicy: Object.freeze({
      policy_id: policyId,
      policy_version: policyVersion,
      // The rules are the local "policy": their hash names this exact set.
      source_policy_hash: digest(RULES_POLICY_DOMAIN, { policy_id: policyId, policy_version: policyVersion, rules: req.rules ?? [] }, PROFILE_ANY),
    }),
    servers: Object.freeze({ ...servers }),
    clientId,
    inbox: guardPath(projectDir, doc.inbox ?? DEFAULT_PATHS.inbox, "inbox"),
    pending: guardPath(projectDir, doc.pending ?? DEFAULT_PATHS.pending, "pending"),
    ledger: guardPath(projectDir, doc.ledger ?? DEFAULT_PATHS.ledger, "ledger"),
    hosted: normalizeHosted(doc.hosted, "hosted"),
    projectDir,
  });
}

// loadApprovalsConfig(projectDir, {path}) -> null when the project has no
// approvals config (approvals mode off: nothing changes). Throws GateError
// when the file exists but cannot be applied; the caller fails closed.
export function loadApprovalsConfig(projectDir, { path } = {}) {
  const file = path ? resolve(projectDir, path) : join(projectDir, APPROVALS_CONFIG_REL);
  if (!existsSync(file)) {
    if (path) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${path} does not exist`);
    return null;
  }
  let doc;
  try {
    doc = parseJson(readFileSync(file, "utf8").replace(/^﻿/, ""), PROFILE_ANY);
  } catch (err) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${relative(projectDir, file) || file} is not valid JSON (${err.message})`);
  }
  return normalizeApprovalsConfig(doc, projectDir);
}

// ---------------------------------------------------------------- the call

// gateTarget(toolName, config, {server, tool}) -> {server_id, tool_name}.
// MCP tools are `mcp__<server>__<tool>` (Claude Code naming); the proxy
// passes server and tool explicitly so both gates name the call the same way.
export function gateTarget(toolName, config, explicit = null) {
  let server = explicit?.server ?? null;
  let tool = explicit?.tool ?? null;
  if (!explicit) {
    const m = /^mcp__(.+?)__(.+)$/.exec(String(toolName));
    if (m) [server, tool] = [m[1], m[2]];
  }
  let serverId;
  if (server !== null) {
    serverId = Object.hasOwn(config.servers, server) ? config.servers[server] : `${MCP_SERVER_NAMESPACE}/${server}`;
  } else {
    serverId = BUILTIN_SERVER_ID;
    tool = String(toolName);
  }
  if (!validServerId(serverId)) refuse(GATE_CODE.TOOL_NAME_INVALID, `server ${JSON.stringify(String(server).slice(0, 80))} does not give a valid server id; map it in the approvals config "servers"`);
  if (!TOOL_NAME.test(tool)) refuse(GATE_CODE.TOOL_NAME_INVALID, `tool name ${JSON.stringify(String(tool).slice(0, 80))} is outside [A-Za-z0-9_.-]{1,128} (spec 01 §3.1)`);
  return { server_id: serverId, tool_name: tool };
}

// buildLocalRequest(config, target, toolInput) -> {envelope, requestHash,
// argumentsHash, argumentsJcs}. envelope carries `arguments` (excluded from
// the hash, spec 01 §3.2) so the approver sees them.
// cwd: Claude Code's working directory for its own tools (Bash, Write, …).
// It is bound into tool_call_id, so an approval for a command in one folder
// does not cover the same command run in another. MCP calls do not depend on
// it, so the guard and the proxy name them the same way.
export function buildLocalRequest(config, target, toolInput, { evidenceRefs = null, proofRefs = null, cwd = null } = {}) {
  let args;
  try {
    args = argumentsHash(toolInput ?? {});
  } catch (err) {
    refuse(GATE_CODE.ARGUMENTS_NOT_CANONICALISABLE, err.code === "ARGUMENTS_NOT_CANONICALISABLE" ? err.message.replace(/^ARGUMENTS_NOT_CANONICALISABLE: /, "") : String(err.message));
  }
  const argsRef = "sha256:" + args.hash;
  const bindCwd = target.server_id === BUILTIN_SERVER_ID && typeof cwd === "string" && cwd !== "";
  const hashed = {
    schema_version: ENVELOPE_V11_SCHEMA_VERSION,
    protocol: "MCP",
    jsonrpc: "2.0",
    method: "tools/call",
    tenant_id: config.tenantId,
    client_id: config.clientId,
    server_id: target.server_id,
    tool_name: target.tool_name,
    // Deterministic: a retry of the same call is the same request.
    tool_call_id: "gate-" + (bindCwd ? sha256Hex(CWD_PREFIX + args.hash + "\n" + cwd).slice(0, 32) : args.hash.slice(0, 32)),
    arguments_hash: args.hash,
    evidence_refs: evidenceRefs ?? [argsRef],
    proof_refs: proofRefs ?? [argsRef],
    delivery_mode: "ADMISSION_ONLY",
    idempotency_key_hash: sha256Hex(IDEMPOTENCY_PREFIX + [config.tenantId, target.server_id, target.tool_name, args.hash].join("\n")),
  };
  const requestHash = admissionRequestHash(hashed);
  return { envelope: { ...hashed, arguments: args.value }, requestHash, argumentsHash: args.hash, argumentsJcs: args.jcs, context: bindCwd ? { cwd } : null };
}

function filePathOf(input) {
  for (const k of ["file_path", "notebook_path", "path"]) if (typeof input?.[k] === "string" && input[k]) return input[k];
  return null;
}

const SHELL_TOOL_NAMES = ["Bash", "PowerShell"];

// A `splitCommandLine`-style splitter ({segments, nested}) as commandForms.
function legacyForms(splitCommand) {
  if (typeof splitCommand !== "function") return null;
  return (cmd) => {
    const { segments = [], nested = [] } = splitCommand(cmd) ?? {};
    return [...segments, ...nested];
  };
}

// Where a path really lands: `.`/`..` folded, symlinks resolved through the
// deepest existing ancestor (the target may not exist yet).
function canonicalPath(base, raw) {
  const abs = resolve(base, raw);
  let existing = abs;
  const rest = [];
  for (let i = 0; i < 64; i += 1) {
    try {
      const real = realpathSync(existing);
      return rest.length ? join(real, ...rest.reverse()) : real;
    } catch {
      const parent = dirname(existing);
      if (parent === existing) break;
      rest.push(existing.slice(parent.length).replace(/^[\\/]+/, ""));
      existing = parent;
    }
  }
  return abs;
}

// Matching errs toward requiring an approval: a rule matches when ANY form
// of the call matches it.
//   tools: a rule naming Bash or PowerShell covers both shell tools;
//   command_regex: the raw line, its top-level and nested commands, and the
//     normalised simple commands `commandForms(line)` gives (quotes and
//     escapes removed, wrappers such as env/sudo dropped, inner shells such
//     as `bash -c '…'` and `eval` opened). The guard passes its shell
//     parser; without one only the raw line is tested;
//   path_glob: the literal path and where it really lands (symlinks).
function ruleMatches(rule, toolName, input, projectDir, commandForms) {
  const names = SHELL_TOOL_NAMES.includes(toolName) ? SHELL_TOOL_NAMES : [toolName];
  if (!rule.tools.some((re) => names.some((n) => re.test(n)))) return false;
  if (rule.command) {
    const cmd = input?.command;
    if (typeof cmd !== "string") return false;
    let forms = [cmd];
    if (typeof commandForms === "function") forms = [...forms, ...commandForms(cmd)];
    if (!forms.some((s) => typeof s === "string" && rule.command.test(s))) return false;
  }
  if (rule.paths) {
    const raw = filePathOf(input);
    if (raw === null) return false;
    const base = projectDir ?? process.cwd();
    const lexical = relative(base, resolve(base, raw)).replace(/\\/g, "/");
    let real;
    try {
      const root = existsSync(base) ? realpathSync(base) : base;
      real = relative(root, canonicalPath(base, raw)).replace(/\\/g, "/");
    } catch {
      real = lexical;
    }
    const forms = [raw.replace(/\\/g, "/"), lexical, real];
    if (!rule.paths.some((re) => forms.some((f) => re.test(f)))) return false;
  }
  if (rule.input) {
    for (const [field, re] of rule.input) {
      const v = input?.[field];
      const s = typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : null;
      if (s === null || !re.test(s)) return false;
    }
  }
  return true;
}

// requirementsFor({config, toolName, toolInput, packOutcome, packPolicies,
// projectDir, commandForms}) -> [{constraint_id, policy, source, reason}]
//   packOutcome: the raw policy-packs evaluateToolCall() result, or null.
//   packPolicies: Map pack_hash -> {policy_id, policy_version}.
// A pack decision "ask" comes from REQUIRE_APPROVAL constraints (policy-packs
// guardDecision); in approvals mode it needs a signed approval.
export function requirementsFor({ config, toolName, toolInput, packOutcome = null, packPolicies = new Map(), projectDir = null, commandForms = null, splitCommand = null }) {
  const out = [];
  const seen = new Set();
  const add = (r) => {
    const key = r.constraint_id + "\n" + JSON.stringify(r.policy);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(r);
  };
  if (config.requirePacks && packOutcome && Array.isArray(packOutcome.results)) {
    for (const r of packOutcome.results) {
      if (r.decision !== "ask") continue;
      const ids = packPolicies.get(r.pack_hash);
      const constraints = (r.evaluation?.constraints ?? []).filter((c) => c?.type === "REQUIRE_APPROVAL");
      if (!ids || constraints.length === 0 || typeof r.source_policy_hash !== "string" || typeof r.evaluation?.rule_id !== "string") {
        // A pack asked but its approval subject cannot be named: fail closed.
        refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `pack ${String(r.pack_id)} asks for approval but its policy cannot be named for an approval subject`);
      }
      for (const c of constraints) {
        add({
          constraint_id: c.constraint_id,
          policy: { policy_id: ids.policy_id, policy_version: ids.policy_version, rule_id: r.evaluation.rule_id, source_policy_hash: r.source_policy_hash },
          source: `pack:${r.pack_id}/${r.matcher_id}`,
          reason: String(r.reason ?? "").slice(0, 300),
        });
      }
    }
  }
  for (const rule of config.rules) {
    if (!ruleMatches(rule, toolName, toolInput ?? {}, projectDir, commandForms ?? legacyForms(splitCommand))) continue;
    add({
      constraint_id: rule.constraintId,
      policy: { ...config.rulesPolicy, rule_id: rule.id },
      source: `rule:${rule.id}`,
      reason: rule.reason,
    });
  }
  return out;
}

// The pending approval request `intentrax approve` reads (spec 02 §4 "The
// approval flow"), one per requirement.
export function approvalRequestFor(requestHash, argumentsHashHex, requirement) {
  // It names a file; an engine-supplied id is checked like a local one.
  if (typeof requirement.constraint_id !== "string" || !CONSTRAINT_ID.test(requirement.constraint_id)) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "constraint_id " + JSON.stringify(String(requirement.constraint_id).slice(0, 80)) + " is not constraint.<name>");
  return { admission_request_hash: requestHash, arguments_hash: argumentsHashHex, constraint_id: requirement.constraint_id, policy: { ...requirement.policy } };
}

// ---------------------------------------------------------------- trust

function readTrustFile(path) {
  const st = statSync(path);
  if (!st.isFile() || st.size > MAX_TRUST_FILE_BYTES) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `${path} is not a readable trust file`);
  return readFileSync(path, "utf8").replace(/^﻿/, "");
}

// The trust inputs, read fresh for each call, and the directory head the
// gate treats as current: a pinned head (newest pinned head present in the
// snapshot), else the head of a snapshot signed by a pinned directory key.
export function loadTrust(config) {
  let directories;
  let approverSets;
  try {
    directories = config.trust.directories.map(readTrustFile);
    approverSets = config.trust.approverSets.map(readTrustFile);
  } catch (err) {
    if (err instanceof GateError) throw err;
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `cannot read the approval trust files (${err.code ?? err.message})`);
  }
  // A pinned head trusts the chain up to it; the newest pinned head found in
  // a snapshot is current. Entries after it are not trusted by the pin.
  let head = null;
  let snapshot = null;
  for (const raw of directories) {
    let doc;
    try {
      doc = JSON.parse(raw);
    } catch {
      continue;
    }
    for (const pinned of config.trust.pinnedDirectoryHeads) {
      try {
        const s = parseDirectoryDocument(raw, selfAssertedDirectoryKeys(doc));
        if (s.tenantID !== config.tenantId) break;
        const at = s.at(pinned);
        if (!snapshot || at.seq > snapshot.seq) {
          snapshot = at;
          head = pinned;
        }
      } catch {
        // not this pin
      }
    }
  }
  if (!head && config.trust.directoryKeys) {
    for (const raw of directories) {
      try {
        const s = parseDirectoryDocument(raw, config.trust.directoryKeys);
        if (s.tenantID === config.tenantId && s.head && (!snapshot || s.seq > snapshot.seq)) {
          snapshot = s;
          head = s.head;
        }
      } catch {
        // not trusted
      }
    }
  }
  if (!head) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, "no tenant key directory snapshot reaches a pinned head or verifies under a pinned directory key");
  return { directories, approverSets, head, snapshot };
}

// ---------------------------------------------------------------- approvals

// readInbox(config, requestHash) -> decoded approvals for this request.
export function readInbox(config, requestHash) {
  if (!existsSync(config.inbox)) return [];
  let names;
  try {
    names = readdirSync(config.inbox).filter((n) => n.endsWith(".json")).sort();
  } catch (err) {
    refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `cannot read the approvals inbox (${err.code ?? err.message})`);
  }
  if (names.length > MAX_INBOX_FILES) refuse(GATE_CODE.APPROVALS_UNAVAILABLE, `the approvals inbox holds more than ${MAX_INBOX_FILES} files; remove used ones`);
  const out = [];
  const seen = new Set();
  for (const name of names) {
    const path = join(config.inbox, name);
    let raw;
    try {
      const st = statSync(path);
      if (!st.isFile() || st.size > MAX_APPROVAL_BYTES) continue;
      raw = readFileSync(path, "utf8").replace(/^﻿/, "");
    } catch {
      continue;
    }
    const a = decodeApproval(raw);
    if (!a || a.tenantId !== config.tenantId || a.requestHash !== requestHash) continue;
    if (seen.has(a.envelope.envelopeHash)) continue;
    seen.add(a.envelope.envelopeHash);
    out.push({ ...a, file: name });
  }
  return out;
}

const NS = 1_000_000_000n;
const nowNs = (ms) => BigInt(ms) * 1_000_000n;

function isoNow(ms) {
  return new Date(ms).toISOString();
}

// One approval (or a set) checked as the verifier checks a sealed record,
// with decided_at = now.
function verifySet(config, trust, call, requirement, approvals, status, nowMs) {
  const admission = {
    admission_request_hash: call.requestHash,
    decided_at: isoNow(nowMs),
    tenant_key_directory_head: trust.head,
  };
  const policy = {
    binding_profile: POLICY_BINDING_PROFILE_V12,
    ...requirement.policy,
    constraints: [{ constraint_id: requirement.constraint_id, status, type: "REQUIRE_APPROVAL", evidence_hash: approvalEvidenceHash(approvals.map((a) => a.envelope.envelopeHash)) }],
  };
  const [check] = checkApprovalEvidence(config.tenantId, admission, policy, call.argumentsHash, {
    attachments: approvals.map((a) => a.raw),
    approverSets: trust.approverSets,
    directories: trust.directories,
    pinnedDirectoryHeads: [...config.trust.pinnedDirectoryHeads],
    directoryKeys: config.trust.directoryKeys,
    approvalServiceKeys: config.trust.approvalServiceKeys,
  });
  return check;
}

// The signing key's state NOW (the verifier checks it at approved_at only).
function keyStateNow(trust, approval, nowMs) {
  if (approval.method !== "TENANT_KEY") return "";
  const sig = approval.envelope.signature;
  const st = trust.snapshot.keyState(sig.keyId, sig.keyVersion);
  if (!st) return GATE_CODE.KEY_NOT_VALID;
  const t = nowNs(nowMs);
  if ((st.revocationReason ?? "") !== "" || st.revokedAt !== undefined) {
    if (st.revocationReason === "KEY_COMPROMISE" || st.revokedAt === undefined || t >= st.revokedAt) return GATE_CODE.KEY_REVOKED;
  }
  if (st.retiredAt !== undefined && t >= st.retiredAt) return GATE_CODE.KEY_RETIRED;
  if ((st.validFrom !== undefined && t < st.validFrom) || (st.validUntil !== undefined && t >= st.validUntil)) return GATE_CODE.KEY_NOT_VALID;
  return "";
}

// A pinned APPROVAL_SERVICE key's state now, for INTENTRAX_ATTESTED_OIDC.
function serviceKeyStateNow(config, approval, nowMs) {
  if (approval.method !== "INTENTRAX_ATTESTED_OIDC" || !config.trust.approvalServiceKeys) return "";
  const sig = approval.envelope.signature;
  const k = config.trust.approvalServiceKeys.resolveKey(sig.keyId, sig.keyVersion);
  if (!k) return GATE_CODE.KEY_NOT_VALID;
  const t = nowNs(nowMs);
  if (k.revocationReason === "KEY_COMPROMISE" || (k.revokedAt !== undefined && t >= k.revokedAt)) return GATE_CODE.KEY_REVOKED;
  if ((k.validFrom !== undefined && t < k.validFrom) || (k.validUntil !== undefined && t >= k.validUntil)) return GATE_CODE.KEY_NOT_VALID;
  return "";
}

function individually(config, trust, call, requirement, a, decision, nowMs) {
  const check = verifySet(config, trust, call, requirement, [a], decision === "REJECT" ? "REJECTED" : "SATISFIED", nowMs);
  if (check.status === APPROVAL_EVIDENCE.VERIFIED) {
    const k = keyStateNow(trust, a, nowMs) || serviceKeyStateNow(config, a, nowMs);
    return k ? { ok: false, code: k } : { ok: true };
  }
  // A single valid approval under min_approvals > 1 fails only the quorum.
  if (check.status === APPROVAL_EVIDENCE.INVALID && check.code === APPROVAL_CODE.QUORUM_NOT_MET) {
    const k = keyStateNow(trust, a, nowMs) || serviceKeyStateNow(config, a, nowMs);
    return k ? { ok: false, code: k } : { ok: true, partial: true };
  }
  return { ok: false, code: check.code || check.status };
}

// checkRequirement -> {constraint_id, policy, source, status, code, detail,
// approvals: [{approval_id, envelope_hash, principal_id, identity_method, not_after}]}
function checkRequirement(config, trust, call, requirement, candidates, consumed, gate, nowMs) {
  const base = { constraint_id: requirement.constraint_id, policy: requirement.policy, source: requirement.source };
  // Candidates name this exact requirement: its constraint AND its policy
  // (two rules may share constraint.operator-review).
  const samePolicy = (a) => a.policy.policy_id === requirement.policy.policy_id && a.policy.policy_version === requirement.policy.policy_version && a.policy.rule_id === requirement.policy.rule_id && a.policy.source_policy_hash === requirement.policy.source_policy_hash;
  const mine = candidates.filter((a) => a.constraintId === requirement.constraint_id && samePolicy(a));
  // Never an arbitrary subset: too many candidates is a refusal.
  if (mine.length > MAX_CANDIDATES) return { ...base, status: GATE_CODE.APPROVAL_INVALID, code: APPROVAL_CODE.ATTACHMENTS_TOO_MANY, detail: `more than ${MAX_CANDIDATES} approvals in the inbox for this call; remove the extra ones`, approvals: [] };
  const invalid = [];
  // Rejection takes precedence (spec 02 §4.2): one valid REJECT refuses.
  for (const a of mine.filter((x) => x.decision === "REJECT")) {
    const r = individually(config, trust, call, requirement, a, "REJECT", nowMs);
    if (r.ok) return { ...base, status: GATE_CODE.APPROVAL_REJECTED, code: GATE_CODE.APPROVAL_REJECTED, detail: `rejected by ${a.principalId} (approval ${a.approvalId})`, approvals: [summary(a)] };
    invalid.push(`${a.file}: ${r.code}`);
  }
  const valid = [];
  let used = 0;
  for (const a of mine.filter((x) => x.decision === "APPROVE")) {
    if (consumed.has(consumedKey(gate, a.approvalId))) {
      used += 1;
      continue;
    }
    const r = individually(config, trust, call, requirement, a, "APPROVE", nowMs);
    if (r.ok) valid.push(a);
    else invalid.push(`${a.file}: ${r.code}`);
  }
  if (valid.length > 0) {
    // At most one approval per principal (quorum counts distinct principals).
    const byPrincipal = new Map();
    for (const a of [...valid].sort((x, y) => (x.envelope.envelopeHash < y.envelope.envelopeHash ? -1 : 1))) {
      if (!byPrincipal.has(a.principalId)) byPrincipal.set(a.principalId, a);
    }
    const set = [...byPrincipal.values()];
    const check = verifySet(config, trust, call, requirement, set, "SATISFIED", nowMs);
    if (check.status === APPROVAL_EVIDENCE.VERIFIED) {
      return { ...base, status: GATE_CODE.APPROVED, code: GATE_CODE.APPROVED, detail: check.statement, approvals: set.map(summary) };
    }
    if (check.code === APPROVAL_CODE.QUORUM_NOT_MET) {
      return { ...base, status: GATE_CODE.QUORUM_NOT_MET, code: GATE_CODE.QUORUM_NOT_MET, detail: `${set.length} valid approval(s) from distinct approvers; the approver set needs more`, approvals: set.map(summary) };
    }
    return { ...base, status: GATE_CODE.APPROVAL_INVALID, code: check.code || check.status, detail: "the approvals do not verify together", approvals: [] };
  }
  if (invalid.length > 0) return { ...base, status: GATE_CODE.APPROVAL_INVALID, code: invalid[0].split(": ").pop(), detail: invalid.slice(0, 4).join("; "), approvals: [] };
  if (used > 0) return { ...base, status: GATE_CODE.APPROVAL_CONSUMED, code: GATE_CODE.APPROVAL_CONSUMED, detail: "every approval for this call was already used (approvals are single use)", approvals: [] };
  return { ...base, status: GATE_CODE.APPROVAL_MISSING, code: GATE_CODE.APPROVAL_MISSING, detail: "no approval for this exact call", approvals: [] };
}

const summary = (a) => ({ approval_id: a.approvalId, envelope_hash: a.envelope.envelopeHash, principal_id: a.principalId, identity_method: a.method, decision: a.decision, not_after: a.notAfter });

// checkAndConsume({config, call, requirements, gate, now}) ->
//   {outcome: "ALLOW"|"DENY", code, results[], consumed[]}
// call: {requestHash, argumentsHash}. Under the ledger lock: reads the inbox,
// checks every requirement, and only when ALL are approved appends the counted
// approvals to the ledger. Any error is a DENY (fail closed).
export function checkAndConsume({ config, call, requirements, gate, now = Date.now() }) {
  const nowMs = typeof now === "function" ? now() : now;
  const trust = loadTrust(config);
  const candidates = readInbox(config, call.requestHash);
  return withLedger(config.ledger, (state) => {
    const results = requirements.map((r) => checkRequirement(config, trust, call, r, candidates, state.consumed, gate, nowMs));
    const order = [GATE_CODE.APPROVAL_REJECTED, GATE_CODE.APPROVAL_INVALID, GATE_CODE.APPROVAL_CONSUMED, GATE_CODE.QUORUM_NOT_MET, GATE_CODE.APPROVAL_MISSING];
    const worst = order.find((s) => results.some((r) => r.status === s));
    if (worst) {
      const first = results.find((r) => r.status === worst);
      return { outcome: "DENY", code: worst, detailCode: first.code, results, consumed: [], head: trust.head };
    }
    const rows = [];
    const ids = new Set();
    for (const r of results) {
      for (const a of r.approvals) {
        if (ids.has(a.approval_id)) continue;
        ids.add(a.approval_id);
        rows.push({ gate, approval_id: a.approval_id, envelope_hash: a.envelope_hash, admission_request_hash: call.requestHash, arguments_hash: call.argumentsHash, constraint_id: r.constraint_id });
      }
    }
    const consumed = appendConsumed(config.ledger, state, rows, isoNow(nowMs));
    return { outcome: "ALLOW", code: GATE_CODE.APPROVED, results, consumed, head: trust.head };
  });
}

// writePending(config, built, requirements) -> {dir, request, approvalRequests[]}
// Files for `intentrax approve`: the request (with its arguments, so the
// approver sees them) and one pending approval request per requirement.
// Owner-only, under the protected guard folder (gitignored).
// requirementKey(r): a file-name-safe id for one requirement, distinct per
// constraint AND policy rule: <constraint_id>--<12 hex of the policy>.
export function requirementKey(requirement) {
  return requirement.constraint_id + "--" + digest(RULES_POLICY_DOMAIN, { requirement_policy: requirement.policy }, PROFILE_ANY).slice(0, 12);
}

export function writePending(config, built, requirements) {
  const dir = join(config.pending, built.requestHash);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const write = (name, value) => {
    const path = join(dir, name);
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, path);
    return path;
  };
  for (const r of requirements) approvalRequestFor(built.requestHash, built.argumentsHash, r);
  const request = write("request.json", built.envelope);
  if (built.context) write("context.json", { note: "Where Claude Code runs this call. The approval covers it in this folder only.", ...built.context });
  const approvalRequests = requirements.map((r) => ({ key: requirementKey(r), path: write(`${requirementKey(r)}.approval-request.json`, approvalRequestFor(built.requestHash, built.argumentsHash, r)) }));
  return { dir, request, approvalRequests };
}

const shellQuote = (s) => (/^[A-Za-z0-9_./:@=-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`);

// The command a person runs (outside the agent) to approve one requirement.
export function approveCommand(config, pending, requirement, built) {
  const rel = (p) => relative(config.projectDir, p).replace(/\\/g, "/");
  const ar = pending.approvalRequests.find((x) => x.key === requirementKey(requirement));
  return [
    "npx @intentrax/sdk approve",
    `--request ${shellQuote(rel(pending.request))}`,
    `--approval-request ${shellQuote(rel(ar.path))}`,
    "--key <your approver key>",
    `--directory ${shellQuote(rel(config.trust.directories[0]))}`,
    `--approver-set ${shellQuote(rel(config.trust.approverSets[0]))}`,
    `--out ${shellQuote(rel(join(config.inbox, `${built.requestHash.slice(0, 16)}-${requirementKey(requirement)}.json`)))}`,
  ].join(" ");
}

export { NS };
