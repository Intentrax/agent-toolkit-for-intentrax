# Replay verifiers (`sdk/typescript/replay`)

Spec 06 ([`docs/architecture/specs/06-replay.md`](../../../docs/architecture/specs/06-replay.md),
approved 2026-11-28 with R-1…R-4) as a library: **decision replay** (§3) and
**execution replay** (§4). The Go port is
`engine/internal/verificationinfra/offlineproof/replay.go`. Both replay the
shared cases in
[`06-replay-cases.json`](../../../docs/architecture/specs/vectors/06-replay-cases.json),
written by `generate-replay-cases.mjs` from this module.

Packed in `@intentrax/sdk` since 1.20.0: `verify-proof` replays the decision
of every admission-lane record (spec 06 §5) and reports it as
`decision_replay`, exactly as the Go offline verifier does
(`offlineproof/decision_replay_verify.go`). The inputs are the export's
disclosures and attachments plus `--policy-document`, `--tenant-keys` and
`--approver-set`. From 1.22.0 exports disclose the tenant settings a record
sealed (`TENANT_SETTINGS`); without them a record that seals
`tenant_settings_hash` replays to `NOT_REPLAYABLE`. A `MISMATCH` is
status `DECISION_REPLAY_MISMATCH` (exit 2) and makes `AUTHORIZATION`
`FAILED`; `policy_reevaluation` is still reported next to it.
`intentrax replay decision|execution` and the public verify facade come in
later releases.

## Decision replay

```js
import { replayDecision } from "./replay/index.mjs";
const report = replayDecision(
  { tenantID, aepHash, canonicalAEPJSON },   // a record verify-proof has verified
  decisionInputs,                             // intentrax.replay.decision_inputs/0.1
  { directoryKeys, pinnedDirectoryHeads, approvalServiceKeys, allowedAudiences },
);
```

Step 1 of §3.2 (integrity and signer trust) is the offline verifier's: pass
only a record whose signatures and pinned `AEP_RECORD` keys `verify-proof`
has checked. A record whose own members are malformed or inconsistent throws
`ReplayError` `RECORD_INVALID`; a malformed inputs document throws
`DECISION_INPUTS_INVALID` with the invalid fields (CLI exit 64).

`intentrax.replay.decision_inputs/0.1` (every member but the first two is
optional; absent means not supplied, `null` is malformed):

| Member | Bound by |
| --- | --- |
| `schema_version`, `aep_hash` | `aep_hash` must name the record being replayed |
| `policy_document` (object or JSON text) | `policy_binding.source_policy_hash` |
| `arguments` | `admission_binding.arguments_hash`, or the opened `tool_commitment` |
| `fact_map` | `policy_binding.fact_map_hash` |
| `openings` (`[{commitment, opening}]`) | the record's tool, withheld-fact and event-salt commitments |
| `approvals`, `approver_sets`, `tenant_key_directories` | constraint `evidence_hash`, `approver_set_hash`, `tenant_key_directory_head` |
| `tenant_settings` | `admission_binding.tenant_settings_hash` (§3.4) |

Trust anchors (pinned directory heads, `TENANT_KEY_DIRECTORY` and
`APPROVAL_SERVICE` keys, extra caller audiences) are options, never inputs.

Steps, each `MATCH`, `MISMATCH` or `NOT_REPLAYABLE` with a reason:

| Step | Re-derives |
| --- | --- |
| `FACTS` | Opens the commitments, rebuilds the event and compares `execution_event_hash`; for `ENGINE_DERIVED_FROM_ARGUMENTS`, re-derives the facts from the arguments with the fact map (`preapproval/factmap.mjs`) |
| `POLICY` | Re-runs C2.1→C2.4 (the SDK policy VM) and compares every sealed evaluation member and the constraint ids and types |
| `CONSTRAINTS` | Re-checks the sealed approval evidence as the verifier does (`preapproval/approvals.mjs`): a verified set reproduces the sealed status and evidence hash |
| `CALLER` | `caller_attestation` (`caller/`, spec 04 §7 conditions 1–6; no nonce cache). A record without one matches |
| `ADMISSION` | The spec 03 §5 table (or the `RECORD_ONLY` rule) on the re-derived values, and the tenant settings in force: `policy_binding_mode`, `caller_signature: REQUIRED`, and `execute_before = decided_at` (to the second) `+ execute_window_seconds`. Reported only after every earlier step matched |

The report is `intentrax.replay.decision_report/0.1` as in §3.3, plus
`rejected_inputs` and, on a mismatch, `first_mismatch`:

- `MATCH`: every step matched.
- `MISMATCH`: a step disagrees with the record. This is **evidence against
  the record** (it makes `AUTHORIZATION` `FAILED` once wired).
- `NOT_REPLAYABLE`: otherwise, with every missing input in `missing_inputs`.

An input that does not hash to the value the record seals is never used and
never a pass: it is listed in `rejected_inputs` (`ARGUMENTS_HASH_MISMATCH`,
`FACT_MAP_HASH_MISMATCH`, `OPENING_NOT_BOUND`, …) and the step that needed it
is `NOT_REPLAYABLE`. A bound commitment whose opened value is out of contract
is the record's own value, so that is a `MISMATCH`
(`OPENING_VALUE_OUT_OF_CONTRACT`).

Records without a `policy_binding/1.2` on the `ADMISSION` lane (denied by a
gate before the policy ran, or with policy binding off) are `NOT_REPLAYABLE`
with `NOT_AN_ADMISSION_RECORD`, `POLICY_BINDING_NOT_SEALED` or
`POLICY_BINDING_NOT_ADMISSION_LANE`. `decisionReplayFirstLine(report)` is the
CLI's first line.

## Execution replay

```js
import { replayExecution } from "./replay/index.mjs";
const report = replayExecution(record, admissionBinding, transcript, {
  attachments: [statementEnvelope], directories, directoryKeys, executorKeys, openings, opened,
  connector,   // optional: {code_digest, run({arguments, readFixture}) -> result}
});
```

1. `EXECUTION_ATTESTED` (`execution/`) must be `ATTESTED` with an execution,
   or the result is `STATEMENT_NOT_ATTESTED` (CLI exit 14).
2. The transcript (`intentrax.replay.execution_transcript/0.1`) is decoded
   strictly (`TRANSCRIPT_MALFORMED` with `invalid_fields`; `null` members are
   malformed). Then, in order: `TRANSCRIPT_AEP_HASH`,
   `TRANSCRIPT_STATEMENT_HASH`, `TRANSCRIPT_HASH` (against
   `outcome.transcript_hash`, `NOT_COMMITTED` when the statement carries
   none), `TOOL`, `ARGUMENTS_HASH` and `RESULT_HASH` (the response minus
   `_meta`). All matching is `TRANSCRIPT_MATCH`; the first that differs is the
   `MISMATCH` reason.
3. With a `connector`, for `DETERMINISTIC` transcripts only: the connector's
   `code_digest` must be the one the transcript names
   (`CONNECTOR_DIGEST_MISMATCH` is `NOT_REPLAYABLE`), every fixture must hash
   to its name, and `run` gets a copy of the recorded arguments and a fixture
   reader. A result that hashes to the signed `result_hash` is
   `RE_EXECUTED_MATCH`; any other result is `MISMATCH`; a connector that
   throws (or returns a promise) is `NOT_REPLAYABLE`.

The module never calls a live system. Hashing the connector artifact and
running it in a sandbox with no network is the CLI's job; this module only
compares the digest the caller computed.

`TRANSCRIPT_MATCH` proves the recorded request and response are the ones the
executor signed. It does not prove the response was true (spec 07 covers
effects).

## Tests

```
node --test replay/test/decision.test.mjs replay/test/execution.test.mjs replay/test/shared-cases.test.mjs
node docs/architecture/specs/vectors/generate-replay-cases.mjs --check   # from the repository root
```
