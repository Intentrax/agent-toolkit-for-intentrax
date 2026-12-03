# Production effect evidence (`sdk/typescript/effects`)

This module assesses the `EFFECT_OBSERVED` and `EFFECT_CONFIRMED` dimensions
from production `intentrax.effect_evidence/0.1`, following
[spec 07 §6.2 and §8](../../../docs/architecture/specs/07-effect-evidence.md)
(approved 2026-11-28 with F-1…F-5). It is the TS twin of the Go offline
verifier (`engine/internal/verificationinfra/offlineproof/effects.go`); both
replay the shared case file
[`07-effect-evidence-cases.json`](../../../docs/architecture/specs/vectors/07-effect-evidence-cases.json).

```js
import { splitProofExport } from "./preapproval/index.mjs";
import { applyEffectEvidence, checkEffectEvidence, effectDisclosures, effectKeyResolver } from "./effects/index.mjs";
const { extras } = splitProofExport(exportJson);        // arguments, openings, attachments
const effect = effectDisclosures(exportJson.disclosures); // the three effect documents
const check = checkEffectEvidence(
  { tenantID, aepHash, executionId, registryEntryId },
  admissionBinding,                       // the sealed admission_binding, or null
  {
    attachments: extras.attachments,       // effect evidence and execution statements
    opened,                                // {arguments_hash, server_id, tool_name} of the admitted call
    arguments: extras.arguments,
    sourceResponses: effect.sourceResponses,
    effectDefinitions: effect.effectDefinitions,
    credentialDeclarations: effect.credentialDeclarations,
    openings: extras.openings,
    keys: effectKeyResolver(keySet12),     // null: no key set pinned
    requireRecompute: false,               // --require-effect-recompute
  },
);
const assessment2 = applyEffectEvidence(assessment, check); // null check: unchanged
```

## Rules

**Authenticity first.** Every attachment that names the record is checked
before any outcome: shape, tenant and record, signature, an `EFFECT_VERIFIER`
key of the pinned key set, and the key's window and revocation at
`attested_at`. Failures are `FAILED` (`EFFECT_EVIDENCE_INVALID:<detail>`); an
unpinned or compromise-revoked key, or no key set, is `NOT_ASSESSED`. An
`AEP_RECORD` key that signs evidence is `SIGNER_PURPOSE_MISMATCH`. A forged
attachment can lower the result. It can never produce `CONTRADICTED` or
`CONFIRMED`.

**The record.** Without an admission binding: `NOT_ASSESSED`. A `DENIED`
record: `NOT_APPLICABLE`, except authentic `CONFIRMED` evidence of the
admitted action, which is `CONTRADICTED` (`EFFECT_DESPITE_DENIAL`).

**The latest execution.** Evidence for the latest execution statement (by
`sequence`) counts; without statements, evidence with
`claimed_outcome_source: ADMISSION` counts. A referenced statement that is not
attached is `INSUFFICIENT_EVIDENCE` (`EXECUTION_STATEMENT_NOT_SUPPLIED`).

**Recomputation, no connector code.** The declarative definition (fetched by
`effect_definition_hash`), the admitted arguments (by `arguments_hash`) and
the source response (by `source_response_hash`) recompute every candidate
(spec 07 §6.1). Any disagreement with a signed member is `FAILED`
(`SIGNED_EVIDENCE_DISAGREES_WITH_RECOMPUTATION:<member>@<evidence_id>`).

**Withheld inputs (F-3).** The signed result is reported, `CONFIRMED` as
`ATTESTED`, labelled `EFFECT_ATTESTED_NOT_RECOMPUTED`, after the checks that
need no response (claimed outcome, target, freshness, timestamps, internal
consistency). `requireRecompute` makes it `INSUFFICIENT_EVIDENCE`
(`EFFECT_RECOMPUTATION_REQUIRED`); an authentic contradiction stays
`CONTRADICTED`.

**No silent latest.** `CONFIRMED` and `CONTRADICTED` among the candidates is
`CONTRADICTED` (`CONFLICTING_OBSERVATIONS`). `PENDING` or
`INSUFFICIENT_EVIDENCE` followed by a final result is not a conflict. Every
candidate is listed in the `EFFECT_CONFIRMED` row's `observations`.

## Evaluator semantics where spec 07 is silent

These are shared with Go and pinned by the case file.

- Pointers are RFC 6901 over `{arguments, record, response, selected}`.
  `record` is the sealed `admission_binding`. Array indexes are `0` or
  `[1-9][0-9]*`.
- A template string starting with `/` is a pointer; any other value is a
  literal.
- `expected` and `probe` read only `arguments` and `record`.
- `bound` pairs put `*` on the left only. The response side must resolve, and
  every value must equal the right side. `select` must match at most one
  element: two is not bound, none selects `null`.
- `observed` pointers that do not resolve read as `null`. `finality` is
  `FINAL` or `PENDING` when the field resolves to a non-null value, and
  `UNKNOWN` otherwise. So absence is never a final contradiction in v0.1.
- Reasons only the issuer can see (`RETRIEVAL_NOT_INDEPENDENT_OF_EXECUTOR`,
  `PROBE_DOES_NOT_TARGET_CLAIMED_EFFECT`) are adopted from the signed evidence.
  They can only lower the result.
- Offline, `CHANNEL_AUTHENTICATED` is the effect verifier's attestation, and
  only an `INTENTRAX_PULL` can carry it. `SIGNED_RECEIPT` is not checked by
  this release, so such evidence is attested.

This is a library with tests; `verify-proof` uses it from an SDK release on.

```
node --test effects/test/effects.test.mjs
```
