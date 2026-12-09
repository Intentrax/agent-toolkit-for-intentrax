# Completeness (`sdk/typescript/completeness`)

The verifier side of
[spec 08](../../../docs/architecture/specs/08-completeness-sequence-reconciliation.md),
approved on 2026-11-28 with every recommended answer (S-1…S-5): the
per-tenant record sequence, signed reconciliation reports, and the §4
limitation change for one proof. It ports the Go offline verifier
(`engine/internal/verificationinfra/offlineproof/completeness.go`,
`engine/internal/registrylayer/persistence/record_sequence.go`). Both replay
the shared case file
[`08-completeness-cases.json`](../../../docs/architecture/specs/vectors/08-completeness-cases.json).

```js
import { sealedRecordSequence, checkSequence, checkReconciliation, assessCompleteness, applyCompleteness } from "./completeness/index.mjs";
```

## Record sequence (`sequence.mjs`)

`sealedRecordSequence(canonicalAepJson, {tenantId, aepHash})` reads
`aep.record_sequence` (`intentrax.aep.record_sequence/0.1`) from the signed
AEP bytes. Older records carry none and are unchanged. A present member fails
closed when:
- a member is missing or unknown;
- `sequence_number` is not a safe integer of at least 1;
- `stream_id` is not `<tenant_id>/<stream>` for the record's tenant, with
  `<stream>` matching `[a-z0-9-]{1,32}`;
- `previous_aep_hash` is malformed, links the record itself, or sits on
  number 1;
- a first record (no `previous_aep_hash`) is above 2^40, the largest random
  start offset;
- the member is not the AEP's last member in its exact canonical bytes
  (`record_sequence.encoding`, which catches `1.0`, `1e6` and members out of
  order).

`checkSequence(records, {streamId})` is §2.4 over one range export. Each
record is `{aep_hash, tenant_id, trusted, record_sequence, admission}`, where
`trusted` is verify-proof's TRUSTED PASS for that proof.
`sequenceRecordFromProof` builds one from a verified proof record. The report
is `intentrax.completeness.sequence_report/0.1`. It adds `chain_breaks` and
`reasons` to the spec's members:
- A `chain_break` is a record whose `previous_aep_hash` is not the record
  before it, or a second stream start after the lowest number.
- `reasons` explain a `VERIFICATION_FAILED` result: a record that did not
  verify, a record without a sequence, an invalid member, mixed streams, or
  two members under one hash.
- Results rank `VERIFICATION_FAILED`, then `FORKED` (forks or chain breaks),
  then `GAPS`, then `CONTIGUOUS`.
- `sequenceExitCode` gives the §2.4 exit codes: 0, 30, 31 and 14.

## Reconciliation (`reconciliation.mjs`)

`verifyReconciliationReport(raw, keys)` checks a signed
`intentrax.reconciliation_report/0.1`, in this order:
1. the envelope structure;
2. signature integrity;
3. the payload rules of §3.2–§3.3;
4. the cross-member rules:
   - `RECONCILIATION_TIME_INVALID` when an unrecorded action falls outside
     the period, the inventory was retrieved before the period ended, or the
     report was attested before retrieval;
   - `RECONCILIATION_COUNTS_INCONSISTENT` when the counts exceed the
     inventory;
   - `RECONCILIATION_RESULT_INCONSISTENT` when the result breaks §3.4, for
     example `pagination_exhausted: false` presented as `COMPLETE`;
5. signer trust: the key must be pinned with purpose `EFFECT_VERIFIER`.

The status is `VERIFIED`, `INSUFFICIENT_EVIDENCE` (an unpinned or
compromised signer) or `FAILED`.

`checkReconciliation({report, exports, inventory, systems}, keys)` is §3.5:
- Each examined stream range must equal a `CONTIGUOUS` sequence report over
  one of the exports.
- When the inventory disclosure (`intentrax.reconciliation_inventory/0.1`)
  is supplied, the verifier recomputes `inventory_hash` and re-runs
  `CORRELATION_KEY_V0_1`. Any disagreement is `FAILED`. The report does not
  carry the connector's operation-to-tool mapping, so only the correlation
  key is re-checked (`OPERATION_TOOL_MATCH_NOT_RECHECKED`).
- Each disclosure item is
  `{correlation_key_hash?, item_ref_commitment, occurred_at, operation, principal_ref, salt}`.
  Its `item_ref_commitment` is a spec 00 §7 fact commitment over the fields
  the match uses:
  `D("INTENTRAX_FACT_COMMITMENT_V0_1", {field: "inventory_item", salt, value: {correlation_key_hash?, occurred_at, operation, principal_ref}})`
  (JCS-INT, `correlation_key_hash` omitted when absent). The signed
  `inventory_hash` covers the commitments, so an item whose fields do not
  open its commitment (`INVENTORY_ITEM_COMMITMENT_MISMATCH`) fails the check.
- `systems` (`{server_id: connector_id}`) says which records belong to the
  reconciled system; a tenant's stream holds every system's records. Only the
  system's records are match candidates. With it:
  - every ADMITTED record of that system decided in the period that no
    in-scope item observed must be flagged `ADMITTED_NOT_OBSERVED`
    (`ADMITTED_RECORD_NOT_FLAGGED` otherwise);
  - `in_scope_count` must equal that system's records.
- Without `systems`, or when a record in the period names no server
  (`COMMITTED` disclosure), the re-match is `NOT_RECHECKED`, never `MATCH`.

`checkReconciliations` fails every verified report whose period overlaps
another report's for the same system.

## One proof (`index.mjs`)

`assessCompleteness(record, {exports, reports, keys, systems})` returns the
§5.4 block `{reconciliation, sequence, report_id?, record_flag?, reasons}`.
A report applies only when all of the following hold:
- it is verified;
- it names the record's system: `systems` maps the record's `server_id` to
  a `connector_id`, as the relying party states;
- its period contains `decided_at`;
- its range contains the record's number;
- the record is at that number in a `CONTIGUOUS` export.

`applyCompleteness(assessment, block)` applies §4 in place:
- `COMPLETE` gives `COMPLETENESS_SCOPED_TO_RECONCILED_SYSTEM`.
- `GAPS_FLAGGED` gives `COMPLETENESS_GAPS_FLAGGED`.
- `INVENTORY_INCOMPLETE` keeps `COMPLETENESS_NOT_ESTABLISHED`, with the
  reason `RECONCILIATION_INVENTORY_INCOMPLETE`.
- Any sequence or reconciliation check adds `COMPLETENESS_TAIL_NOT_ANCHORED`.

The verdict and the dimension rows never change. A record without
`record_sequence`, with nothing supplied, keeps its assessment exactly.

From SDK 1.19.0, `intentrax verify-proof` uses it for one proof: a record
that seals `record_sequence` is reported with it, a malformed member fails
closed, and the assessment carries the unchecked block
(`uncheckedCompleteness` + `applyCompleteness`) and a `completeness:` line.
`test/verify-proof.test.mjs` runs `verify-proof` on signed sequenced fixtures
(`test-fixtures/record-sequence/`, written by the Go
`sandbox-sample-proof-gen -record-sequence-fixtures-dir`). It must reproduce
`record-sequence-expected.json`, which the Go offline verifier writes and
checks (`engine/cmd/offline-proof-verifier`, `-update-assessment-fixtures`).

From SDK 1.21.0 the CLI has the Go offline verifier's commands too:

```
intentrax verify-sequence --export <range.json> [--trusted-keys <set.json>] [--json]
intentrax verify-reconciliation --report <rec.json> --export <range.json> [--export …] \
  [--disclosures <inventory.json>] [--trusted-keys <set.json>] [--connector server_id=connector_id …] [--json]
intentrax verify-proof <proof.json> [--range-export <range.json> …] [--reconciliation-report <rec.json> …] \
  [--connector server_id=connector_id …]
```

- Each proof of a range export is verified as `verify-proof` would, against
  `--trusted-keys` and the bundled key sets, without exiting: a proof that
  fails closed (a malformed `record_sequence` included) is a record that did
  not verify, and a record is trusted only with signer trust `TRUSTED` and
  status `PASS` (a proof rejected for its bound evidence never vouches for
  its place in the stream).
- `verify-sequence` prints `checkSequence`'s report (`--json`) or a summary,
  and exits 0 (`CONTIGUOUS`), 30 (`GAPS`), 31 (`FORKED`), 14
  (`VERIFICATION_FAILED`) or 64 (usage).
- `verify-reconciliation` prints `checkReconciliation`'s check without the
  payload (`--json`) or a summary, and exits 0 (`VERIFIED`), 14 (`FAILED`),
  15 (`INSUFFICIENT_EVIDENCE`) or 64 (usage). The report signer is pinned
  only by an `EFFECT_VERIFIER` key of a `published_key_set/1.2`.
- `verify-proof` with a range export or a report replaces the unchecked
  block with `assessCompleteness`'s, applies §4 to the final assessment and
  recomputes `report_hash`. The verdict, status and exit code never change;
  `--connector` alone supplies nothing.

`test/cli.test.mjs` runs all three on the signed fixtures and must reproduce
`test-fixtures/record-sequence/completeness-cli-expected.json`, which the Go
offline verifier writes and checks
(`engine/cmd/offline-proof-verifier/completeness_cli_fixtures_test.go`). The
fixture set adds a forked record and a reconciliation report signed by a demo
`EFFECT_VERIFIER` key derived from a public seed (never trust it outside
tests).

Two differences from the Go CLI remain, both on inputs that are refused
either way:
- `--trusted-keys` adds to the bundled key sets, as it does for
  `verify-proof`, where Go's `-trusted-keys` replaces them.
- A range-export proof that fails structural validation is a record that
  did not verify (exit 14), where Go's stricter decoder can call it a usage
  error (exit 64).

```
node --test completeness/test/completeness.test.mjs completeness/test/verify-proof.test.mjs completeness/test/cli.test.mjs
```
