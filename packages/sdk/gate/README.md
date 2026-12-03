# Approvals mode for the gates (`sdk/typescript/gate`)

With signed pre-approval, ENFORCE means the engine will not admit an
unapproved request. The call is actually stopped by the gate in front of the
tool. This module makes the two gates the SDK ships enforce approvals
themselves:

- `intentrax guard`, the Claude Code `PreToolUse` hook (`guard/`);
- `intentrax mcp proxy`, the stdio MCP proxy (`mcp/`).

A call the project marks **approval-required** runs only when a valid, signed
`intentrax.approval/0.1` envelope covers that exact call. Specs:
`docs/architecture/specs/01-admission-request-v1.1.md` (§3.2, §4.1, §4.3) and
`02-approval-record.md` (approved 2026-11-21, amended 2026-11-22).

Approvals mode is **opt-in**. Without `.intentrax/guard/approvals.json`,
nothing changes and this module is never loaded.

> **Local and not trust-bearing.** A local gate's decision, its ledger of used
> approvals and its records live on this machine. The approvals are real
> signatures by your human approvers, but anyone who can write this folder can
> change what the gate does. In hosted mode, an ADMITTED call is backed by the
> engine's signed record.

## Which calls need an approval

- **Policy packs** (`.intentrax/policy.jsonc`): a pack that decides `ask`
  does so because of a `REQUIRE_APPROVAL` constraint. In approvals mode, that
  ask needs a signed approval for the pack's constraint and policy
  (`{policy_id, policy_version, rule_id, source_policy_hash}`) instead of a
  click. Turn this off with `"require": {"packs": false}`.
- **`require.rules`** in `approvals.json`. These use the guard-rule matchers
  (`tools`, `command_regex`, `path_glob`, `input_regex`), plus an optional
  `constraint_id` (default `constraint.operator-review`). Their approval
  subject is `policy {policy_id: "local.guard.approvals", policy_version: "1",
  rule_id: <rule id>, source_policy_hash: D("INTENTRAX_GATE_APPROVAL_RULES_V0_1",
  {policy_id, policy_version, rules})}`. Editing the rules therefore makes
  earlier approvals stop matching. Matching errs toward requiring an
  approval:
  - a rule matches when any form of the call matches it;
  - a rule naming `Bash` or `PowerShell` covers both;
  - `command_regex` is tested against the raw line and against each
    normalised simple command the guard's shell parser gives. Quotes and
    escapes are removed, `env`/`sudo` wrappers are dropped, and `bash -c '…'`
    and `eval` bodies are opened. So `\make release` and
    `bash -c 'make release'` match `^make release`;
  - `path_glob` is tested against the literal path and the
    symlink-resolved path.

  Like every guard rule, a command built at run time can get past it.

An approval never lifts a **block**. A built-in block, a guard-rule block or a
pack block stays a block. A valid approval answers only the approval
requirement: any other `ask`, such as a built-in one, still asks.

## What "valid" means

The gate runs the offline verifier's own check
(`preapproval/approvals.mjs`, the port of the Go verifier), with the gate's
clock as `decided_at`. It adds no new cryptography.

| Check | Refusal code (in the deny reason / `requirements[].code`) |
| --- | --- |
| Signature under an `APPROVER` key that the tenant key directory registers for a `HUMAN` principal. The directory is trusted by a **pinned head** (`trust.pinned_directory_heads`) or a **pinned `TENANT_KEY_DIRECTORY` key** (`trust.directory_keys`). `INTENTRAX_ATTESTED_OIDC` approvals need `trust.approval_service_keys` | `SIGNER_NOT_TRUSTED`, `SIGNATURE_INVALID`, `APPROVER_NOT_HUMAN`, `APPROVER_KEY_PRINCIPAL_MISMATCH`, `APPROVAL_SERVICE_KEY_NOT_PINNED` |
| `subject.admission_request_hash` and `subject.arguments_hash` are this call's, and `subject.constraint_id` and `subject.policy` are the requirement's | the approval is not a candidate (`APPROVAL_MISSING`), or `ARGUMENTS_HASH_MISMATCH`, `CONSTRAINT_MISMATCH`, `POLICY_MISMATCH` |
| `approved_at` ≤ now + 60 s, now < `not_after`, validity ≤ 24 h, strict RFC 3339 times, `single_use: true` | `APPROVED_AFTER_DECISION`, `APPROVAL_EXPIRED`, `APPROVAL_VALIDITY_TOO_LONG`, `APPROVAL_TIME_INVALID`, `SINGLE_USE_REQUIRED` |
| The approver set in force at the directory head lists the approver, allows the identity method and key, covers the constraint and policy (`may_approve`), and the quorum of distinct principals is met | `APPROVER_SET_NOT_IN_FORCE`, `APPROVER_NOT_LISTED`, `APPROVER_NOT_AUTHORISED`, `APPROVAL_QUORUM_NOT_MET` |
| **Gate only:** the signing key is not revoked or retired, and is inside its window, *now*. A key revoked after it signed stops its pending approvals here; for `KEY_COMPROMISE`, every signature | `APPROVER_KEY_REVOKED`, `APPROVER_KEY_RETIRED`, `APPROVER_KEY_NOT_VALID_NOW` |
| **Gate only:** single use. The approval has not already been counted by this gate | `APPROVAL_ALREADY_USED` |
| **Gate only:** rejection wins. One valid `REJECT` refuses the call | `APPROVAL_REJECTED` |

Fail closed: a config, trust file, inbox or ledger that cannot be read gives
`APPROVALS_UNAVAILABLE` or `APPROVAL_LEDGER_BROKEN`. So do arguments that
cannot be canonicalised (`ARGUMENTS_NOT_CANONICALISABLE`: duplicate names,
lone surrogates, non-finite numbers, integers beyond ±(2^53−1)), a tool name
outside spec 01's charset (`TOOL_NAME_INVALID`), more than 16 approvals in
the inbox for one call, and any error at all. Every one of these refuses the
call. A config that exists but cannot be applied refuses **every** shell,
write and MCP call in the guard, and every `tools/call` in the proxy, until
someone fixes it. Reads are not affected.

## The exact call: a local admission request

An approval signs an `admission_request_hash` (spec 01 §3.2). Locally there
is no request on the wire, so the gate derives a deterministic v1.1 envelope
from the call. The same call always gives the same hash:

- `arguments_hash`: spec 01 §4.1 over the tool input, which is Claude Code's
  `tool_input` or the proxy's `params.arguments`. The hook parses its stdin
  strictly, so duplicate names are refused.
- `server_id`: `servers.<name>` from the config, or `local.mcp/<name>` for
  `mcp__<name>__<tool>`; `local.claude-code/builtin` for Claude Code's own
  tools.
- `tool_name`: the MCP tool (or `Bash`, `Write`, …).
- `client_id` `intentrax-gate.local`. `tool_call_id`, `evidence_refs`,
  `proof_refs` and `idempotency_key_hash` are derived from `arguments_hash`.
  They do not come from the JSON-RPC id, which changes on every retry.
- For Claude Code's own tools, `tool_call_id` also binds the working
  directory (the hook's `cwd`). An approval for `make release` in one folder
  does not cover it in another. The deny message names the folder, and the
  pending folder holds it in `context.json`. MCP calls do not depend on it.

The guard and the proxy name an MCP call the same way, so one approval covers
both. Each gate counts it once.

## The flow (local)

1. The call is denied. The reason names the requirement, the code and the
   exact command. The gate also writes
   `.intentrax/guard/approvals/pending/<admission_request_hash>/request.json`
   (the envelope with its arguments) and one
   `<constraint_id>--<policy key>.approval-request.json` per requirement (two
   rules with the same constraint get separate files).
2. **A person, outside the agent,** runs the command:

   ```
   npx @intentrax/sdk approve --request .intentrax/guard/approvals/pending/<h>/request.json \
     --approval-request .intentrax/guard/approvals/pending/<h>/<constraint>--<key>.approval-request.json \
     --key <approver key> --directory .intentrax/guard/approvals/tenant-key-directory.json \
     --approver-set .intentrax/guard/approvals/approver-set.json \
     --out .intentrax/guard/approvals/inbox/<name>.json
   ```

   `intentrax approve` recomputes both hashes, shows the exact arguments and
   signs.
3. The agent retries the same call. The gate finds the approval in the inbox,
   checks it, counts it once in `.intentrax/guard/approvals-consumed.jsonl`,
   and lets the call through (no objection; Claude Code's own rules still
   apply). The decision is recorded in the guard's local chain, with
   `trust_bearing: false`.

Set it up with no account:

```
npx @intentrax/sdk approve keygen --tenant-id local-acme --principal-id approver:local:alice \
  --key-id alice-2026 --out ~/.intentrax/approver-key.json --registration-out registration.json
npx @intentrax/sdk guard approvals init --tenant-id local-acme --registration registration.json
npx @intentrax/sdk guard approvals status
```

`approvals init` writes a tenant key directory that registers the keys
(checking each proof of possession) and sets an approver set. It pins the
directory head in `approvals.json`. The directory entries are signed with a
one-off key that is not kept. To change approvers, run `init` again. By
default `may_approve` covers the local rules' policy and every pack in
`.intentrax/policy.jsonc`; `--may-approve <constraint_id>@<policy_id>`
overrides that. With a hosted tenant, use its directory snapshot and approver
set instead (the proof export's disclosures), and pin its directory key or
head.

## Hosted mode (optional, flag-gated)

`"hosted": {"enabled": true, "api_base": "https://api.intentrax.com",
"api_key_env": "INTENTRAX_API_KEY"}`. For an approval-required call, the gate
`POST`s the v1.1 envelope, with its `arguments` and any approvals for it in
the inbox, to `/v1/agent/admissions`:

- `PENDING_APPROVAL`: refused with the console `approve_url` (and the CLI
  command);
- `DENIED`: refused with the engine's `admission_reason`;
- `ADMITTED`: the receipt must name this request, carry `execute_recheck:
  intentrax.execute_recheck/0.1` and a decision record, and be inside
  `execute_before`. Then the execute-time re-check (spec 01 §4.3, `recheck.mjs`,
  a port of Go's `Recheck`) compares the arguments about to be sent with the
  **admitted** `arguments_hash`. A mismatch is refused with the spec's
  `-32001` body (`ARGUMENTS_MISMATCH` / `TOOL_MISMATCH`).
- `ADMITTED` alone is not enough. Under `RECORD_ONLY`, or with no
  `REQUIRE_APPROVAL` rule for this call, the engine admits without asking
  anyone. So the gate allows an ADMITTED call only in two cases:
  - the gate saw the engine hold this exact request as `PENDING_APPROVAL`
    first (a marker it writes in the pending folder);
  - a valid local signed approval covers the call.

  Otherwise the call is refused with `ADMITTED_WITHOUT_APPROVAL`. Each
  engine decision record is used once per gate (`APPROVAL_ALREADY_USED`).

Every transport, HTTP or receipt problem refuses the call. The hook then makes
one network call per approval-required call (timeout `timeout_ms`, default
10 s).

## Config (`.intentrax/guard/approvals.json`)

```json
{
  "schema": "intentrax.gate.approvals/v0.1",
  "tenant_id": "local-acme",
  "trust": {
    "directory": ".intentrax/guard/approvals/tenant-key-directory.json",
    "approver_sets": [".intentrax/guard/approvals/approver-set.json"],
    "pinned_directory_heads": ["<64 hex>"]
  },
  "require": { "packs": true, "rules": [{ "id": "release", "tools": ["Bash"], "command_regex": "^make release" }] },
  "servers": { "stripe": "com.stripe/mcp" }
}
```

Optional members: `trust.directory_keys` and `trust.approval_service_keys`
(`[{key_id, key_version, public_key_hex, valid_from?, valid_until?}]`),
`policy {policy_id, policy_version}` for the rules, `client_id`, `inbox`,
`pending`, `ledger` and `hosted`. Every path must lie inside
`.intentrax/guard/`, which the guard blocks the agent from changing. A trust
file the agent could edit would let it pin its own approver. Unknown members
are refused.

## Limits

- **The approver key decides everything.** An agent that can read it can sign
  approvals. The guard blocks the agent from running `intentrax approve` and
  from touching files named like approver keys (`*approver*key*.json`). In
  approvals mode it also blocks globs like `approver*` and searches for
  `private_seed_hex`. Like every guard rule, these block by name. Keep the key
  where the agent's OS user cannot read it: another account, another machine,
  or a hardware-backed store.
- The ledger is local. Deleting both the ledger and its head file (which the
  guard blocks the agent from doing) makes used approvals usable again until
  they expire (`not_after`, default 15 minutes).
- Another `PreToolUse` hook that rewrites the input (`updatedInput`) runs
  outside this check. The guard checks the input it receives.
- An approval is counted when the gate lets the call through. If Claude
  Code's own rules then ask you and you decline, the approval is used up.
  That is the safe direction.
- The MCP proxy reads its config and pack policy when it starts. Restart it
  after changing them. Trust files and the inbox are read on every call.
- A hook runtime or proxy from an SDK without `gate/` ignores
  `approvals.json`. `guard status` flags it; reinstall with SDK 1.15.0 or
  later.
- Hosted mode is built against the engine's v1.1 admission API. In production
  that API is behind a flag that is OFF today.

## Tests

```
node --test gate/test/gate.test.mjs gate/test/e2e.test.mjs guard/test/approvals.test.mjs mcp/test/approvals.test.mjs
```

They cover approve → allow, replay, tampered arguments, wrong signer, revoked,
compromised and retired keys, expiry, missing approvals, rejection, quorum,
untrusted trust files, ledger damage, malformed config, hosted outcomes, the
spec 01 §4.3 re-check vectors, the 27 shared Go/TS approval-evidence cases
replayed through the gate, and the full local flow with the real `intentrax
approve` CLI.
