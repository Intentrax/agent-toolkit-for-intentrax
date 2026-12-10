# TypeScript / Node.js SDK

## Install

```bash
npm install @intentrax/sdk
```

The package is public on npm (Apache-2.0). Everything below that says
"offline" or "local" runs today with no API key: `init --dry-run`,
`check-init`, `verify-proof` (sandbox sample proofs, including tampered ones,
are bundled at `examples/sandbox/`), `verify-pdf-receipt`, `sandbox` (the
local assurance sandbox below), `scan`, `guard`, `policy`, `approve`,
`readback` and `mcp`. A free key (admit and record your agent's requests,
and verify any Intentrax proof) is available by signing in at
<https://console.intentrax.com/sign-in?return_to=%2Fapp%2Fcustomer%2Fengine-access%3Ftrack%3Dfree>. Execution keys, signed proofs and your
sandbox base URL are issued after a production review:
<https://www.intentrax.com/request-architectural-review>.

First-wave SDK lane for AI apps, MCP clients, SaaS products, browser-adjacent
tooling, and Node.js service integrations.

This package must consume shared Intentrax specs and conformance vectors from
`../shared-specs` and `../conformance`. It must not redefine EEO, AEP,
canonical serialization, proof verification, policy decisions, or tier
enforcement.

Public surfaces:
- `@intentrax/sdk` for deterministic canonicalization and verification envelopes
- `@intentrax/sdk/http` for explicit HTTP API-wrapper execution
- `intentrax init <adapter>` for local developer adapter onboarding
- `intentrax check-init --output-dir <dir>` for offline adapter init verification
- `intentrax verify-proof <proof-export.json>` for offline proof verification:
  integrity hashes, ed25519 signatures and quorum, the signed-payload binding,
  and signer pinning against published key sets
- `intentrax verify-pdf-receipt <receipt.pdf>` for local downloaded PDF receipt
  byte/hash verification
- `intentrax sandbox` for the local assurance sandbox: a signed decision, an
  executor report, an independent read-only outcome check (`--check` runs your
  own) and offline verification with ephemeral local keys, no account and no
  network. Verdicts are capped at `LOCAL_NON_TRUST_BEARING`: never production
  assurance. See [sandbox/README.md](sandbox/README.md) for the limitations.
- `intentrax scan [dir]` (1.8.0; gates across files in 1.8.1) lists the destructive or consequential actions
  an agent can reach in a project and flags broad credentials, missing gates
  and success reported without a read-back. Heuristic and static: nothing is
  run or sent. See [scan/README.md](scan/README.md).
- `intentrax readback` and `@intentrax/sdk/readback` (1.8.0): `confirmThenReport`
  reads the system of record with your read-only check before anyone reports
  success (`CONFIRMED`, `CAUGHT …`, `PENDING`, `UNKNOWN`). Results are
  `SELF_REPORTED`, not an Intentrax attestation. See
  [readback/README.md](readback/README.md).
- `intentrax verify-proof ... --tlog-trust <doc> [--tlog-bundle <bundle>]` and
  `@intentrax/sdk/tlog` (1.9.0): opt-in transparency-log inclusion checks
  against a trust document you pin (log key, witness keys, quorum). No log is
  published yet and none is bundled; without `--tlog-trust` nothing changes.
  See [tlog/README.md](tlog/README.md).
- `intentrax mcp pin|check|proxy` and `@intentrax/sdk/mcp` (1.8.0) pin a
  third-party MCP server's tool definitions, report changes (exit 10,
  `CHANGED …`) and block changed or new tools in a stdio proxy. Offline; tool
  descriptions never leave your machine. Covers tool definitions only. It does
  not show that the server's code or behaviour is unchanged. See
  [mcp/README.md](mcp/README.md).

- `intentrax guard claude-code` (1.11.0) installs a local Claude Code
  PreToolUse hook. Before a tool call it blocks (force push, `rm -rf` of a
  root or home, `DROP`/`TRUNCATE`, `terraform destroy`, …) or asks (pushes,
  deploys, recursive deletes, SQL writes, consequential MCP tools); allow
  means no objection, and Claude Code's own permission rules still apply. It
  also applies the policy packs below. Every decision is appended to a local,
  hash-chained record that `guard verify` checks offline. No account, no
  network; the record is local and not trust-bearing. Run it inside a
  project: from 1.13.0 it refuses your home folder, where
  `.claude/settings.json` is Claude Code's user-wide settings file. See
  [guard/README.md](guard/README.md).
- `intentrax policy list|show|hash|validate|init --from-scan|check` (1.10.0):
  open policy packs, one per scan category. Each is a C2 policy that decides
  allow (no objection), ask or block for an agent's tool call, for example
  destructive shell commands, force pushes to protected branches, database
  writes outside DEV, refunds above a set amount, and email outside your
  domain. `init --from-scan` writes a draft `.intentrax/policy.jsonc` that
  selects the packs the scan matched and pins each by its `pack_hash`. Facts
  are read from the tool input on this machine (self-reported); the decision
  can be re-checked from the policy hash. Pattern matching: a pack can miss a
  call phrased in a way it does not recognise. See
  [policy-packs/README.md](policy-packs/README.md).
- `intentrax approve` (1.10.0) signs an `intentrax.approval/0.1` approval or
  rejection with a local, human APPROVER key after recomputing the request
  hashes and showing you the request; `approve keygen` makes the key and its
  registration request. Local only: nothing is sent. See
  [approve/README.md](approve/README.md).
- `@intentrax/sdk/outputbinding` and `verify-proof --answer-file <answer.txt>
  [--quote-file <quote.txt>]` (1.11.0): when a proof seals a rendered-output
  binding, `verify-proof` reports it and says who computed the answer hash
  (`ENGINE_COMPUTED`: Intentrax hashed the text itself; or
  `PRODUCER_DECLARED_AT_ISSUANCE`: the company declared it). `--answer-file`
  checks an answer text against it (`ANSWER_MISMATCH` exits 1), and
  `--quote-file` whether a quote is part of that answer. A match is a match
  against the sealed hash, never a verdict on whether the answer is correct.
  See [outputbinding/README.md](outputbinding/README.md).
- `@intentrax/sdk/envelope` (1.10.0): the spec 00 primitives (RFC 8785 JCS,
  `D(domain, value)`, and the `intentrax.signed_envelope/1.0` verifier with
  pinned keys), byte-identical to the Go engine's. It verifies; it holds no
  keys. See [envelope/README.md](envelope/README.md).
- `intentrax verify-proof` (1.10.0) also checks signed pre-approval records
  (specs 01–03). It checks the sealed admission decision and
  `policy_binding/1.2` for consistency, and re-runs the ADMISSION-lane policy
  when the export opens the withheld facts. It re-checks sealed approvals
  against the attached approval envelopes, the approver set and the tenant key
  directory. You trust the directory through a head you pin
  (`--pin-directory-head`) or a `published_key_set/1.2` key, and can supply
  documents with `--tenant-keys` / `--approver-set`. An approval that was not
  verified never upgrades the verdict. Since 1.12.0 it also re-derives the
  policy facts from the admitted arguments when the export discloses the
  tenant's fact map (`facts_rederived`; facts that do not re-derive fail
  closed), and `--receipt-ref <receipt-ref.json>` compares an MCP receipt
  reference with the sealed tool and arguments hash (`receipt_match`:
  CONSISTENT, INCONSISTENT or WITHHELD; never a verdict). See
  [preapproval/README.md](preapproval/README.md).
- From 1.14.0, `verify-proof` adds two more dimensions to pre-approval
  records:
  - **`CALLER_AUTHENTICITY`** (spec 04) checks the agent's own signature on
    the admission request against the tenant key directory. See
    [caller/README.md](caller/README.md).
  - **`EXECUTION_ATTESTED`** (spec 05) checks execution statements attached
    to the export. Their signature and key are checked first, so a forged
    attachment can lower the result but never raise it. See
    [execution/README.md](execution/README.md).

  A statement checked as `ATTESTED` also removes
  `EXECUTE_RECHECK_NOT_ATTESTED`.

  From 1.18.0 both rows match the Go offline verifier row for row (rows,
  reasons, limitations and verdict; shared file
  `docs/architecture/specs/vectors/r2b-verify-proof-parity.json`). Only
  execution statements that name the record replace the row. An Intentrax
  executor key pinned only for another purpose is `SIGNER_PURPOSE_MISMATCH`.
  `--caller-audience <url>` accepts a caller statement audience besides the
  production one, for example a sandbox. A `FAILED` caller signature is
  status `CALLER_AUTHENTICITY_FAILED`, and a `FAILED` execution statement is
  `EXECUTION_EVIDENCE_INVALID`. Both exit 2.

- `verify-proof` re-derives the admission decision (1.20.0, spec 06 §5;
  part of milestone R2b, which is not complete). For an
  admission record (`admission_binding` with a `policy_binding/1.2` on the
  `ADMISSION` lane), `verify-proof` re-derives the decision offline (facts,
  policy, constraints, caller, admission outcome) from the export's
  disclosures and attachments plus `--policy-document`, `--tenant-keys` and
  `--approver-set`. It is reported as `decision_replay`: `MATCH`,
  `NOT_REPLAYABLE` with the missing inputs (never a pass), or `MISMATCH`,
  which is status `DECISION_REPLAY_MISMATCH` (exit 2) and makes
  `AUTHORIZATION` `FAILED`. The text output states the outcome on its own line.
  The Go offline verifier reports the same (same shared parity file).
  `policy_reevaluation` is still reported. From 1.22.0 the export's
  `TENANT_SETTINGS` disclosure (the settings version the record sealed) is
  a replay input; without it a record that seals `tenant_settings_hash`
  replays to `NOT_REPLAYABLE`. See [replay/README.md](replay/README.md).
- From 1.15.0, `verify-proof` checks **production effect evidence** (spec 07):
  `intentrax.effect_evidence/0.1` attachments that name the record are checked
  against `EFFECT_VERIFIER` keys of a `published_key_set/1.2` you give with
  `--trusted-keys` (authenticity first), then recomputed from the disclosed
  source response, the admitted arguments and the effect definition
  (disclosed, or given with `--effect-definition`), with no connector code.
  They replace the `EFFECT_OBSERVED` and `EFFECT_CONFIRMED` rows. Evidence
  that is not authentic or disagrees with its recomputation is
  `EFFECT_EVIDENCE_INVALID` (exit 2). `--require-effect-recompute` refuses
  attested results. A proof without effect evidence reports exactly as
  before. Production records do not carry effect evidence yet. See
  [effects/README.md](effects/README.md) and `@intentrax/sdk/effects`.
- From 1.15.0, **approvals mode** (opt-in) is wired into `intentrax guard`
  and `intentrax mcp proxy`: with `.intentrax/guard/approvals.json`, a call
  marked approval-required runs only when an approval envelope, signed by one
  of your registered human approvers, covers that exact call and folder
  (`intentrax guard approvals init|status`). Local and not trust-bearing. See [gate/README.md](gate/README.md) and
  `@intentrax/sdk/gate`.
- From 1.16.0, `verify-proof` reads a record's signed **assurance target**
  (spec 09; `aep.assurance_target`: L1 `DECISION_RECORD`, L2
  `AUTHORIZED_AND_ATTESTED`, L3 `EFFECT_CONFIRMED`) and assesses the record
  under that profile at least. `--profile <assurance-profile>` lets a relying
  party ask for more, never less. A target of L2 or above also needs a
  `VERIFIED` `CALLER_AUTHENTICITY`, or the verdict is capped at
  `INSUFFICIENT_EVIDENCE` (`CALLER_NOT_AUTHENTICATED_FOR_TARGET`). With a
  target or `--profile`, the assessment is schema
  `intentrax.verification.assessment/0.2` and an `assurance level:` line
  states a level only with `VERIFIED_FOR_SCOPE`. A malformed or `L4` target
  fails closed. The exit code is unchanged, and a record without a target
  (every record issued today) reports exactly as before unless you pass
  `--profile`. See [assurance/README.md](assurance/README.md).
- From 1.19.0, `verify-proof` reads a record's signed **record sequence**
  (spec 08; `aep.record_sequence`: its number in its tenant's record stream).
  The report adds `record_sequence`, and the assessment adds a `completeness`
  block beside the verdict (`reconciliation=NOT_SUPPLIED
  sequence=NOT_CHECKED`, also printed as a `completeness:` line). One proof
  alone never shows that no record is missing, so the limitation
  `COMPLETENESS_NOT_ESTABLISHED` stays. A malformed member, another tenant's
  stream, or a member that is not the AEP's last fails closed. The exit code
  is unchanged, and a record without a sequence (every record issued today)
  reports exactly as before. See [completeness/README.md](completeness/README.md).
- From 1.21.0, `verify-sequence` checks a **range export** (every proof of
  one record stream between two numbers) for gaps and forks, and
  `verify-reconciliation` checks a signed **reconciliation report** against
  range exports; `verify-proof --range-export … --reconciliation-report …
  --connector server_id=connector_id` adds the checked completeness block for
  one proof. The verdict and exit code of `verify-proof` never change. See
  [completeness/README.md](completeness/README.md).

The published package exports Node-runnable `.js` modules with `.d.ts` type
declarations and is gated on Node 20 and Node 24.

## Local assurance sandbox (no key, no network)

`intentrax sandbox` runs one consequential action through the whole flow,
in-process: a signed decision before execution, an executor report (a
self-report), an independent read-only check of the outcome, a sealed bundle,
and offline verification (eight per-dimension assessments and the verdict rule).

```bash
npx @intentrax/sdk sandbox                          # sample action; outcome confirmed
npx @intentrax/sdk sandbox --scenario contradicted  # ALLOW + "SUCCEEDED", but the read disagrees
npx @intentrax/sdk sandbox --check ./my-check.mjs   # a read-only check of YOUR system
```

What it is not:
- **Not production assurance.** Every signature is made by an ephemeral key
  generated on your machine (`environment: "local"`, `trust_bearing: false`,
  written under the gitignored `.intentrax/local/`). The best possible verdict
  is `LOCAL_NON_TRUST_BEARING`, never `VERIFIED_FOR_SCOPE`, whatever key set
  you pin. A contradiction is still reported as `CONFLICTING_EVIDENCE`.
- **Not a production proof.** The bundle uses the preview effect-assurance
  format. `verify-proof`, hosted verify and the Verification Mark reject it.
- **Your check is yours.** A `--check` read is labelled `SELF_REPORTED`, not an
  Intentrax-pulled authoritative read. It runs in a worker thread, is
  read-only by contract only, and is the only code in a run that could touch
  a network.
- It never reads, derives or requests a production or published sandbox key.

Limitations, exit codes and the `verify` options (`--keys`, `--issuer-keys`,
`--require-external-issuer`): [sandbox/README.md](sandbox/README.md).

One-command adapter onboarding:

```bash
npx @intentrax/sdk init claude-code --dry-run
npx @intentrax/sdk init cursor
npx @intentrax/sdk init mcp
npx @intentrax/sdk init langchain
npx @intentrax/sdk init langgraph
npx @intentrax/sdk init vercel-ai-sdk
npx @intentrax/sdk init cursor --force
npx @intentrax/sdk check-init --output-dir .
```

For the hosted engine, pass your engine tenant (shown on Engine Access in the
console) and the hosted base URL. `INTENTRAX_TENANT_ID` (from 1.23.0) and
`INTENTRAX_BASE_URL` work in place of the flags; a flag wins over the variable.
With neither, init targets a locally run engine (`http://127.0.0.1:8080`,
tenant `tenant-local-dev`).

```bash
npx @intentrax/sdk init claude-code --base-url https://api.intentrax.com --tenant-id YOUR_ENGINE_TENANT_ID
```

The MVP-native adapter set is Claude Code, Cursor, MCP, LangChain, LangGraph,
and Vercel AI SDK. The same command also exposes expanded scaffold aliases for
Custom Agent, CrewAI, AutoGen, OpenClaw, n8n, and DeepFlow so teams can try the
admission-only path without changing AEVN/AEP authority or treating those
aliases as MVP-native hooks.

The init command creates `.intentrax/agent-adapter.json`,
`.intentrax/sample-admission-request.json`, `.intentrax/action-receipt.json`,
`.intentrax/submit_sample.curl`, and
`.intentrax/hooks/<adapter-native-hook>.mjs`, plus
`.intentrax/wiring/<adapter-host-wiring>.md`, when not run with `--dry-run`. It
does not store API keys, signing keys, or tenant secrets. The sample admission
request uses the locked private-alpha Agent Gateway refs and an allowed
contract-only action for the selected adapter surface.

The command is safe to rerun when generated files are unchanged. If an existing
`.intentrax` file has local edits, `intentrax init` fails closed before writing
anything; pass `--force` only after reviewing the local changes you intend to
replace.

The generated hook starter builds a fresh admission request for the local
adapter event, drops auth-like fields before hashing, and fails closed when a
submitted admission is denied or unavailable. It still does not execute tools,
mutate payloads, re-run policy, or generate proofs inside the adapter.

The generated host wiring guide shows where to import the hook starter in the
selected host surface and is hash-bound into both `.intentrax/agent-adapter.json`
and `.intentrax/action-receipt.json`. It is developer setup guidance only, not
canonical evidence or production authorization.

After writing files, the CLI prints a no-secret `curl` command that submits the
sample with `X-Intentrax-Tenant-ID`, `X-Intentrax-Api-Key`, and
`X-Intentrax-Idempotency-Key`. Set `INTENTRAX_API_KEY` from your secret manager
before running it.

`.intentrax/action-receipt.json` is a hash-bound developer summary for the
generated sample. It links the adapter profile, admission envelope, hook
starter, host wiring guide, submit command, and future AEVN/AEP proof export or
registry reference path. It is not canonical proof and does not authorize
production traffic.

Offline init verification:

```bash
npx @intentrax/sdk check-init --output-dir . --json
```

`check-init` verifies the initialized `.intentrax` directory without
`INTENTRAX_API_KEY`, runtime access, or network submission. It checks the
expected files, validates the Agent Gateway sample fixture through the SDK
admission semantics, recomputes the action receipt, generated hook source, and
host wiring guide hash bindings, and imports the generated hook in no-submit
mode with a
secret-bearing fixture to confirm the starter does not leak secrets or require
network access. Human output is a concise pass/fail line; `--json` emits the
deterministic status, boundary assertions, file hashes, and errors.

Expanded scaffold aliases:

```bash
npx @intentrax/sdk init custom-agent
npx @intentrax/sdk init crewai
npx @intentrax/sdk init autogen
npx @intentrax/sdk init openclaw
npx @intentrax/sdk init n8n
npx @intentrax/sdk init deepflow
```

Local proof export verification:

Sandbox sample proofs ship with the package in `examples/sandbox/` (see its
README): a valid sandbox proof plus tampered and unpinned variants. They are
produced by the engine's own proof pipeline under published sandbox keys, so
these commands work immediately after `npm install @intentrax/sdk`, with no key,
no network, and no runtime:

```bash
npx @intentrax/sdk verify-proof node_modules/@intentrax/sdk/examples/sandbox/sandbox-proof-export.json
npx @intentrax/sdk verify-proof node_modules/@intentrax/sdk/examples/sandbox/tampered-aep-swap.json
```

To verify your own artifact, point the command at any proof lookup JSON export
downloaded from your tenant's `/v1/proofs/{proof_id}/export?format=json`. The
production key set is bundled, so you don't need any flags. Pass extra key sets
(for example, ones that revoke a key) with `--trusted-keys <file>`.

`verify-proof` reads a registry-backed proof lookup JSON export and, offline:

1. recomputes the proof lookup, proof record, verification bundle, and AEP hashes;
2. verifies every ed25519 signature over the signed payload
   (`canonical_payload_json`) and the signature quorum;
3. checks that the signed payload carries the record's own AEP, so the AEP cannot
   be rewritten after signing even if every outer hash is recomputed;
4. checks each signer against published key sets: the bundled production set
   (`trust/production-key-set.json`, trust-bearing), the bundled sandbox set
   (`trust/sandbox-key-set.json`, not trust-bearing), and any `--trusted-keys` files.
   A revocation in any loaded set wins. Since 1.14.2 the package also ships
   `trust/production-key-set-1.2.json` (`published_key_set/1.2`). It holds the
   same AEP_RECORD keys plus the APPROVAL_SERVICE and TENANT_KEY_DIRECTORY keys
   that signed pre-approval records need. It is opt-in: pass it with
   `--trusted-keys node_modules/@intentrax/sdk/trust/production-key-set-1.2.json`
   to re-check sign-in approvals;
5. checks that at least the key set's `min_trusted_signers` distinct trusted keys
   signed. The production set requires 2. A proof's own quorum isn't enough,
   because a signature can be stripped along with the quorum and roster entries
   that describe it. When several sets vouch for the signers, the strictest
   minimum applies.

| Status | Exit | Meaning |
|---|---|---|
| `PASS` | 0 | Every signer is a published, trust-bearing key, and enough distinct keys signed |
| `SANDBOX_NON_TRUST_BEARING` | 0 | Every signer is a published sandbox key: the mechanics check out, but this is not production assurance |
| `UNPINNED_SIGNER` | 3 | Signatures are valid, but a signer is not in any trusted key set, so who signed is unproven |
| `INSUFFICIENT_TRUSTED_SIGNERS` | 3 | Every signer is trusted, but fewer distinct keys signed than the key set requires (signatures may have been stripped) |
| `REVOKED_SIGNER`, `MIXED_TRUST` | 3 | Not a trusted result |
| (none) | 2 | An integrity, signature, or binding check failed (failed closed) |

Policy binding (SDK 1.5.0). A proof issued under the AEP 1.1 policy-binding
profile carries `policy_binding` inside its signed AEP. The binding names the
hash-pinned policy the engine evaluated (`source_policy_hash`,
`compiled_policy_hash`), the evaluation (`evaluation_hash`,
`execution_event_hash`, `decision`, `rule_id`) and, when one exists, a
`mandate_hash`. It also lists every constraint of the matched rule with an
explicit `status`: `NOT_EVALUATED` (not checked, no evidence) or `SATISFIED`
(with the `evidence_hash` of a real approval artifact). Today every constraint
is `NOT_EVALUATED`. `verify-proof` copies the binding into the report as
`policy_binding`, and states it in words as `policy_binding_statement`. For
example, an execute proof reads "evaluated COMPLIANT … Constraint
constraint.operator-review (REQUIRE_APPROVAL): NOT CHECKED (NOT_EVALUATED)",
meaning allowed, approval not checked. Proofs without a binding verify exactly
as before, and their report has neither key. A binding fails closed (exit 2),
even when its signatures are genuine, if it is malformed, claims anything other
than `enforcement: "RECORD_ONLY"`, has `SATISFIED` without evidence or
`NOT_EVALUATED` with evidence, or has an unknown constraint status.
`RECORD_ONLY` means the decision was recorded when the proof was issued. It
does not mean the decision was enforced.

Re-checking the decision (SDK 1.6.0). A binding also seals the facts the policy evaluated
(`evaluated_facts`: `lane` and `mutation_performed`). `verify-proof` re-derives
the decision instead of trusting it:

1. It rebuilds the evaluated event from those facts, and requires the lane to
   match the one the signed proof itself names.
2. It resolves the policy by its `source_policy_hash`: first a
   `--policy-document <file>` (as served by
   `GET https://api.intentrax.com/v1/policies/{source_policy_hash}`), then the
   published registry bundled in `trust/policies/`.
3. It re-runs the policy engine. The SDK carries a full port of it
   (`reevaluatePolicy`, `compilePolicyDocument`, `evaluateCompiledPolicy`),
   checked against vectors generated by the Go engine.

The report carries `policy_reevaluation`: `MATCH` (with `policy_source`) or
`NOT_RECHECKED` (with a `reason`). A re-run that does not reproduce every
sealed value fails closed (exit 2), even under genuine signatures. A `MATCH`
proves the decision follows from the sealed facts and the published rule. It
does not independently witness that the facts are true; the runtime's
signature attests to them.

A passing verification shows the record is unaltered since signing, genuinely
signed, and bound to its own AEP. It does not show that the described action was
carried out or had its intended effect. The verifier also rejects private key
material markers. It does not require the runtime server, network access, or
private keys.

Since 1.4.0 the report also carries `verification_assessment`, printed as a
table. It states what the proof establishes and what it does not:

- `assurance_profile`: every proof issued today is `LEGACY_DECISION_RECORD`,
  which requires only `RECORD_INTEGRITY`.
- `assessments[]`: one row per dimension (`RECORD_INTEGRITY`,
  `SIGNER_AUTHENTICITY`, `AUTHORIZATION`, `EXECUTION_REPORTED`,
  `EXECUTION_ATTESTED`, `EFFECT_OBSERVED`, `EFFECT_CONFIRMED`, `CAUSAL_CHAIN`)
  with `result`, `provenance`, `reasons` and `limitations`. `SIGNER_AUTHENTICITY`
  is `VERIFIED` only when the status is `PASS`; every dimension after it is
  `NOT_ASSESSED` for a legacy proof.
- `verdict`: derived from the rows by a fixed rule, never asserted by a signer.
  `VERIFIED_FOR_SCOPE` (record intact, trusted signers; the scope is the
  required dimensions only), `INTEGRITY_ONLY` (signer not established),
  `CONFLICTING_EVIDENCE` (since 1.7.0: any dimension is `CONTRADICTED`, required
  or not, for example a sealed `NON_COMPLIANT` policy decision on a trusted
  proof) or `VERIFICATION_FAILED` (for example a revoked signer).
- `limitations[]`: machine-readable codes with text. A legacy proof always lists
  `EXECUTION_NOT_ATTESTED`, `EFFECT_NOT_VERIFIED`, `POLICY_BINDING_SYNTHETIC` and
  `COMPLETENESS_NOT_ESTABLISHED`, plus `SIGNER_AUTHENTICITY_REQUIRES_PINNED_ANCHORS`
  when the signer is not established.
- When the proof seals an AEP 1.1 `policy_binding` (RECORD_ONLY), only a
  re-evaluation `MATCH` can lift `AUTHORIZATION` above `REPORTED`.
  - A re-checked `COMPLIANT` decision whose matched rule has no unchecked
    constraint is `VERIFIED` (provenance `VERIFIER_COMPUTED`), with
    `POLICY_EVENT_SELF_REPORTED` and `POLICY_DECISION_NOT_ENFORCED`.
  - With a `NOT_EVALUATED` constraint it stays `REPORTED`.
  - When the decision was not re-checked, `COMPLIANT` is `REPORTED`
    (provenance `INTENTRAX_DECISION`), with `POLICY_EVALUATION_NOT_RECHECKABLE`.
  - `NON_COMPLIANT` is `CONTRADICTED` and `ERROR` is `INSUFFICIENT_EVIDENCE`
    either way.
  - `POLICY_CONSTRAINT_NOT_EVALUATED` is added when a constraint was not
    checked. The verdict does not change.

The block is additive: `status`, `signer_trust` and the exit code are unchanged.
The model is exported (`deriveAssuranceVerdict`, `buildLegacyVerificationAssessment`,
`ASSURANCE_PROFILES`, ...) and matches the Go offline verifier's
`verification_assessment`.

The JSON proof export remains authoritative. Downloaded PDF receipts are
human-readable companions and should be checked against their exported hash
metadata, not treated as replacement proof material.

Local PDF receipt verification:

```bash
npx @intentrax/sdk verify-pdf-receipt \
  .intentrax/proof-001-aep-receipt.pdf \
  --pdf-hash "$X_INTENTRAX_PDF_HASH" \
  --report-out .intentrax/pdf-receipt-verification.report.json
```

`verify-pdf-receipt` reads downloaded PDF bytes, checks the `%PDF-` header,
recomputes SHA-256, and compares it with the runtime `X-Intentrax-PDF-Hash`
header. It validates only the human-readable PDF companion. The canonical JSON
proof export and AEP evidence remain the source of truth.

Programmatic receipt and export helpers:

```js
import {
  buildProofExportHttpRequest,
  buildReceiptVerificationHttpRequest,
} from "@intentrax/sdk/http";
```

`buildReceiptVerificationHttpRequest` builds the runtime/OpenAPI receipt
verification request for `POST /v1/proofs/verify`. `buildProofExportHttpRequest`
builds `GET /v1/proofs/{proof_id}/export?format=json|aep-json|pdf`; JSON and
AEP JSON are authoritative proof exports, while PDF is a deterministic
human-readable receipt.

Reading a Verification Mark verdict off a response:

```js
import { readVerificationVerdict } from "@intentrax/sdk";

// `response` can be a bare verification envelope, any object carrying an
// `intentrax_verification` envelope, or an MCP tool result whose
// `structuredContent` carries one.
const verdict = readVerificationVerdict(response);
if (verdict.verified) {
  // verdict.display_state === "verified", verdict.severity === "green"
  console.log(verdict.proof_id, verdict.verify_url, verdict.assurance_level);
}
```

The `intentrax_verification` envelope is a backend-produced, public-safe
projection — `{ display_state, proof_id, verify_url, assurance_level,
signature }`. The SDK is a strict READER: `readVerificationVerdict`,
`normalizeVerificationMarkEnvelope`, and `validateVerificationMarkEnvelope`
validate the envelope's SHAPE only. They never re-derive crypto, recompute
validity, or regenerate a proof — `verified` is exactly the backend's
`display_state === "verified"`. `signature` is a STATUS projection (e.g.
`"pass"`), never a raw signature; a value that looks like raw signing material
is refused so it can never leak. An absent or malformed envelope yields a safe,
non-verified reading rather than throwing.

Binding the rendered output to a proof (execute request `/1.1`):

```js
import { bindIntentExecuteOutput, verificationPointerMetaTag } from "@intentrax/sdk";
import { executeIntentHttp } from "@intentrax/sdk/http";

// Bind exactly the text the page will show inside its data-intentrax-output
// region(s). The request becomes schema /1.1 with an output_binding block.
const request = bindIntentExecuteOutput({
  intent_id: "intent-refund-8812",
  tenant_id: process.env.INTENTRAX_TENANT_ID,
  action: "APPROVE_REFUND",
  idempotency_key: "refund-8812-v1",
  proof_chain_fixture_ref: "intent-execute",
  schema_version: "intentrax.runtime.intent_execute.request/1.0",
}, renderedOutput);

const result = await executeIntentHttp(request, transport, {
  base_url: process.env.INTENTRAX_BASE_URL,
  api_key: process.env.INTENTRAX_API_KEY,
});
```

The engine seals the binding inside the signed proof (`aep.output_binding`,
`binding_source: PRODUCER_DECLARED_AT_ISSUANCE`), and the public verifier
relays it only from that signed proof. The browser extension recomputes the
`intentrax-content/1.0` hash over the page's visible marked output and shows the
green Verification Mark only when the proof is valid and the hashes match. A
copy of the proof id on different content stays neutral.

`validateIntentExecuteRequest` mirrors the engine: `output_binding` is accepted
only under `/1.1` (a `/1.0` body carrying it is refused as `body`), is decoded
strictly (exactly `content_hash`, `hash_algorithm`, `normalization`), and its
`content_hash` must be 64 lowercase hex, optionally `sha256:`-prefixed. `/1.0`
requests are unchanged. The execute lane is fail-closed per tenant (HTTP 423
until live execution is enabled, HTTP 403 until the tenant is allowlisted).

Correlating an admission with the execution that follows it:

```js
import { executeIdempotencyKeyHash } from "@intentrax/sdk";

// One raw key K per logical action. Execute sends K itself; the admission
// sends only its SHA-256 (no domain prefix). The engine links the execution
// under SHA-256(K), so the two correlate.
const key = "refund-8812-v1";
const admission = { /* ...agent admission fields... */ idempotency_key_hash: executeIdempotencyKeyHash(key) };
const execute = { /* ...execute fields... */ idempotency_key: key };
```

Hooks generated by `intentrax agent init` admit under
`executeIdempotencyKeyHash(agentHookExecuteIdempotencyKey(request_payload_hash))`
and return that raw key as `execute_idempotency_key` in the hook result: send it
unchanged as the execute `idempotency_key`. The engine also uses these links for
durable idempotency: once a key has executed one request, a different request
under the same key is refused with HTTP 409, even after a runtime restart.
