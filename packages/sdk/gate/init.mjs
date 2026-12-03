// `intentrax guard approvals init`: set up local approvals mode with no
// hosted account.
//
// It builds a tenant key directory (spec 00 §5) that REGISTERs the human
// approver keys you pass (registration files from `intentrax approve keygen`,
// each with its proof of possession) and then SETs an approver set (spec 02
// §2), and pins that directory's head in .intentrax/guard/approvals.json. The
// directory entries are signed with a one-off key that is thrown away: trust
// comes from the pinned head, and the directory can never be extended. To
// change approvers, run init again (a new directory, a new pinned head).
//
// With a hosted tenant, use its directory snapshot and approver set instead
// (proof export disclosures), and pin its TENANT_KEY_DIRECTORY key or head.

import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { DOMAIN_FACT_COMMITMENT, PROFILE_ANY, PROFILE_INT, PURPOSE, SIGNING_PREFIX, digest, parseEnvelope, parseJson, serialize } from "../envelope/index.mjs";
import { DIRECTORY_SCHEMA_VERSION, ENTRY_SCHEMA_VERSION, approverSetHash, decodeApproverSet, parseDirectoryDocument, selfAssertedDirectoryKeys } from "../preapproval/directory.mjs";
import { APPROVALS_CONFIG_REL, APPROVALS_SCHEMA, DEFAULT_CONSTRAINT, GateError, LOCAL_POLICY, loadApprovalsConfig, loadTrust } from "./approvals.mjs";

export const INIT_DIRECTORY_REL = ".intentrax/guard/approvals/tenant-key-directory.json";
export const INIT_APPROVER_SET_REL = ".intentrax/guard/approvals/approver-set.json";
const DIRECTORY_KEY_ID = "local-guard-directory";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const fail = (message) => {
  throw new GateError("APPROVALS_INIT_REFUSED", message);
};

function isoSeconds(ms) {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function writeFile(path, value) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n");
  renameSync(tmp, path);
}

function parseRegistration(text, i, tenantId) {
  let r;
  try {
    r = parseJson(text, PROFILE_INT);
  } catch (err) {
    fail(`registration ${i + 1} is not valid JSON (${err.message})`);
  }
  if (!isObject(r) || !isObject(r.key) || typeof r.proof_of_possession_hex !== "string") fail(`registration ${i + 1} is not an \`intentrax approve keygen\` registration ({key, proof_of_possession_hex, tenant_id})`);
  for (const k of Object.keys(r)) if (!["key", "proof_of_possession_hex", "tenant_id", "valid_from", "valid_until"].includes(k)) fail(`registration ${i + 1}: unknown member ${JSON.stringify(k)}`);
  if (r.tenant_id !== tenantId) fail(`registration ${i + 1} is for tenant ${JSON.stringify(r.tenant_id)}, not ${JSON.stringify(tenantId)}`);
  // Human-only approvers (spec 02 §2.1).
  if (r.key.purpose !== PURPOSE.APPROVER || r.key.principal_type !== "HUMAN") fail(`registration ${i + 1}: only HUMAN APPROVER keys approve (spec 02 §2.1)`);
  return r;
}

// The {constraint_id, policy_id} pairs the project's pack policy can ask
// approval for, plus the local rules' policy.
export async function defaultMayApprove(projectDir, { importPacks = () => import("../policy-packs/index.mjs") } = {}) {
  const out = [{ constraint_id: DEFAULT_CONSTRAINT, policy_id: LOCAL_POLICY.policy_id }];
  const file = join(projectDir, ".intentrax", "policy.jsonc");
  if (existsSync(file)) {
    let loaded;
    try {
      loaded = (await importPacks()).loadPolicyFile(file);
    } catch (err) {
      fail(`.intentrax/policy.jsonc cannot be loaded (${err.message}); fix it, or pass --may-approve`);
    }
    for (const e of loaded.entries ?? []) {
      const c = e.pack?.approval?.constraint_id;
      const p = e.compiled?.policy_id ?? e.pack?.policy?.policy_id;
      if (typeof c === "string" && typeof p === "string") out.push({ constraint_id: c, policy_id: p });
    }
  }
  const seen = new Set();
  return out.filter((m) => !seen.has(m.constraint_id + "\n" + m.policy_id) && seen.add(m.constraint_id + "\n" + m.policy_id));
}

// initApprovals(projectDir, {tenantId, registrations: [text], mayApprove,
// minApprovals, now}) -> {head, directory, approverSet, config, lines}
export function initApprovals(projectDir, { tenantId, registrations, mayApprove, minApprovals = 1, now = Date.now() }) {
  if (typeof tenantId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId)) fail("--tenant-id must match [A-Za-z0-9._:-]{1,128}");
  if (!Array.isArray(registrations) || registrations.length === 0) fail("pass at least one --registration (from `intentrax approve keygen --registration-out`)");
  if (!Array.isArray(mayApprove) || mayApprove.length === 0) fail("nothing to approve: pass --may-approve <constraint_id>@<policy_id>");
  const regs = registrations.map((t, i) => parseRegistration(t, i, tenantId));
  const recordedAt = isoSeconds(now);

  // A one-off directory key: it signs these entries and is then discarded.
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyHex = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("hex");
  const signEntry = (payload) => {
    const message = SIGNING_PREFIX + serialize({ payload, payload_type: ENTRY_SCHEMA_VERSION }, PROFILE_INT);
    return { payload_type: ENTRY_SCHEMA_VERSION, payload, signatures: [{ alg: "ED25519", key_id: DIRECTORY_KEY_ID, key_version: "1", public_key_hex: publicKeyHex, signature_hex: sign(null, Buffer.from(message, "utf8"), privateKey).toString("hex") }] };
  };
  const registeredBy = digest(DOMAIN_FACT_COMMITMENT, { field: "registered_by", salt: randomBytes(32).toString("hex"), value: "intentrax guard approvals init" }, PROFILE_ANY);
  const entries = [];
  const add = (fields) => {
    const payload = {
      schema_version: ENTRY_SCHEMA_VERSION,
      tenant_id: tenantId,
      entry_seq: entries.length + 1,
      ...(entries.length ? { prev_entry_hash: parseEnvelope(JSON.stringify(entries.at(-1))).envelopeHash } : {}),
      registered_by_hash: registeredBy,
      recorded_at: recordedAt,
      ...fields,
    };
    entries.push(signEntry(payload));
  };
  const principals = new Map();
  for (const r of regs) {
    add({ op: "REGISTER", key: r.key, valid_from: r.valid_from ?? recordedAt, ...(r.valid_until ? { valid_until: r.valid_until } : {}), proof_of_possession_hex: r.proof_of_possession_hex });
    const ids = principals.get(r.key.principal_id) ?? [];
    ids.push(r.key.key_id);
    principals.set(r.key.principal_id, ids);
  }
  const may = [...mayApprove].sort((a, b) => (a.constraint_id + "\n" + a.policy_id < b.constraint_id + "\n" + b.policy_id ? -1 : 1));
  const set = {
    approvers: [...principals.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([principal, keyIds]) => ({
      identity_methods: ["TENANT_KEY"],
      key_ids: [...new Set(keyIds)].sort(),
      may_approve: may,
      principal_id: principal,
    })),
    min_approvals: minApprovals,
    schema_version: "intentrax.approver_set/0.1",
    separation_of_duties: { approver_must_differ_from_caller: true },
    tenant_id: tenantId,
    version: 1,
  };
  try {
    decodeApproverSet(JSON.stringify(set));
  } catch (err) {
    fail(`the approver set is not valid (${err.message})`);
  }
  add({ op: "SET_APPROVERS", approver_set_hash: approverSetHash(set) });
  const directory = { schema_version: DIRECTORY_SCHEMA_VERSION, tenant_id: tenantId, entries };
  // Every check the gate will make: proofs of possession, chain, set hash.
  let snapshot;
  try {
    snapshot = parseDirectoryDocument(JSON.stringify(directory), selfAssertedDirectoryKeys(directory));
  } catch (err) {
    fail(`the directory does not verify (${err.message}); is each registration exactly as keygen wrote it?`);
  }

  const configPath = join(projectDir, APPROVALS_CONFIG_REL);
  let doc = { schema: APPROVALS_SCHEMA, tenant_id: tenantId, require: { packs: true, rules: [] } };
  if (existsSync(configPath)) {
    try {
      doc = JSON.parse(readFileSync(configPath, "utf8"));
    } catch (err) {
      fail(`${APPROVALS_CONFIG_REL} exists and is not valid JSON (${err.message}); fix or remove it first`);
    }
    if (!isObject(doc) || doc.schema !== APPROVALS_SCHEMA) fail(`${APPROVALS_CONFIG_REL} exists with another schema; remove it first`);
    if (doc.tenant_id !== tenantId) fail(`${APPROVALS_CONFIG_REL} is for tenant ${JSON.stringify(doc.tenant_id)}`);
  }
  doc.trust = { directory: INIT_DIRECTORY_REL, approver_sets: [INIT_APPROVER_SET_REL], pinned_directory_heads: [snapshot.head] };
  writeFile(join(projectDir, INIT_DIRECTORY_REL), directory);
  writeFile(join(projectDir, INIT_APPROVER_SET_REL), set);
  writeFile(configPath, doc);
  // Load it back exactly as the gate will.
  const config = loadApprovalsConfig(projectDir);
  loadTrust(config);
  return {
    head: snapshot.head,
    directory: INIT_DIRECTORY_REL,
    approverSet: INIT_APPROVER_SET_REL,
    config: APPROVALS_CONFIG_REL,
    approvers: set.approvers.map((a) => ({ principal_id: a.principal_id, key_ids: a.key_ids })),
    may_approve: may,
    lines: [
      `wrote ${INIT_DIRECTORY_REL} (${entries.length} entries: ${regs.length} approver key(s), then the approver set; signed with a one-off key that was not kept)`,
      `wrote ${INIT_APPROVER_SET_REL} (${set.approvers.length} human approver(s), min_approvals ${minApprovals}; may approve ${may.map((m) => `${m.constraint_id}@${m.policy_id}`).join(", ")})`,
      `pinned directory head ${snapshot.head} in ${APPROVALS_CONFIG_REL}`,
    ],
  };
}
