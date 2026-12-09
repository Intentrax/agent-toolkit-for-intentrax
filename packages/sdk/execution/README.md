# Execution attestation (`sdk/typescript/execution`)

This module assesses the `EXECUTION_ATTESTED` dimension, following
[spec 05 §6](../../../docs/architecture/specs/05-executor-attestation.md) as
amended on 2026-11-28 (§11).

An executor is a separate component that alone holds the tool credential. It
signs `intentrax.execution_statement/0.1` envelopes:
- **execution statements** say what it sent and what came back;
- **refused attempts** say that it sent nothing, and why.

The statements travel as proof-export `attachments`.

```js
import { assessExecutionAttested, applyExecutionAttested } from "./execution/index.mjs";
const row = assessExecutionAttested(
  { tenantID, aepHash, executionId, registryEntryId },
  admissionBinding,
  {
    attachments,          // the export's attachments
    executorKeys,         // EXECUTOR_ATTESTATION keys of published_key_set/1.2 (operator INTENTRAX)
    directories, pinnedDirectoryHeads, directoryKeys, // the tenant key directory (operator TENANT)
    openings, opened,     // COMMITTED records: call_commitment openings, and openDisclosures()
  },
);
const assessment2 = applyExecutionAttested(assessment, row);
```

## Rules

**Authenticity comes first (rows 1 and 2).** The export is unsigned, so every
statement that names the record is checked before anything else. Row 1 gives
`FAILED`, `EXECUTION_STATEMENT_INVALID:<detail>`, when a statement:
- is malformed;
- names another record or admission;
- has a bad signature;
- is signed by a key of the wrong purpose;
- is signed by a key that was not valid at its `attested_at`.

Row 2 gives `INSUFFICIENT_EVIDENCE` when the key is unpinned or
compromise-revoked.

A statement that fails these checks can lower the result. It can never produce
`CONTRADICTED` or `ATTESTED`.

**The record's outcome comes next (rows 3–13).**
- A `DENIED` record:
  - with no execution statements, `NOT_APPLICABLE`;
  - with an authenticated one, `CONTRADICTED`.
- An `ADMITTED` record:
  - a mismatched call, or a call outside the admission window, is `CONTRADICTED`;
  - two terminal statements are `CONTRADICTED`;
  - a broken chain is `FAILED`;
  - only `IN_PROGRESS` statements give `PENDING`;
  - an unopened `COMMITTED` call gives `NOT_ASSESSED` (`FACTS_WITHHELD`);
  - one terminal statement gives `ATTESTED` (`EXECUTION_ATTESTED:<status>`);
  - only refused attempts give `ATTESTED` (`EXECUTION_REFUSED_BY_EXECUTOR:<reason>`).

Refused attempts are listed in `refused_attempts` and never count as evidence
of an unauthorised execution.

**Executor keys.**
- `INTENTRAX` operators are trusted through the key set. A key pinned only
  for another purpose is `SIGNER_PURPOSE_MISMATCH` (`FAILED`), not unpinned.
- `TENANT` operators are trusted through every trusted directory snapshot (a
  pinned head, plus the full vouched chain when the directory key is
  supplied). The strictest entry wins.
- A compromise revocation untrusts every statement by the key.
- Validity windows and routine revocations apply at `attested_at`.

**`applyExecutionAttested`** replaces the dimension row in an assessment and
derives the verdict again. When the result is `ATTESTED`, it also removes
`EXECUTE_RECHECK_NOT_ATTESTED`.

**`bindsExecutionStatements(record, attachments)`** says whether any
attachment is an execution statement naming the record. `verify-proof`
replaces the row only then, as the Go verifier does.

`verify-proof` uses this module (from 1.14.0; Go parity on whole exports
from 1.18.0). The shared Go/TS files are
`docs/architecture/specs/vectors/05-execution-attested-cases.json` and
`r2b-verify-proof-parity.json`.

```
node --test execution/test/execution.test.mjs execution/test/verify-proof-parity.test.mjs
```
