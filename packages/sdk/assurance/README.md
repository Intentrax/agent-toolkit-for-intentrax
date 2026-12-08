# Assurance levels L1–L4 (spec 09, verifier side)

The verifier side of
[spec 09](../../../docs/architecture/specs/09-assurance-level-issuance.md)
§3.1 and §4. From SDK 1.16.0, `intentrax verify-proof` uses it: a record
that seals `aep.assurance_target` is assessed under that profile at least,
and `--profile <assurance-profile>` lets a relying party ask for more. The
report then adds `assurance_target`, the assessment is schema 0.2, and the
human output adds an `assurance level:` line. Nothing issues
`aep.assurance_target` yet.

- `sealedAssuranceTarget(canonicalAepJson)` reads the trailing AEP member
  `assurance_target` (`intentrax.aep.assurance_target/0.1`). A member that is
  present but malformed or out of contract returns `invalid` fields, and the
  verifier must then fail closed. Examples: an `L4` target, a profile that
  does not match its level, or a member that is not the AEP's last member in
  canonical bytes.
- `selectAssuranceProfile(target, relyingPartyProfile)` picks the stronger
  of the record's target (`LEGACY_DECISION_RECORD` when there is none) and
  the relying party's profile. A relying party can ask for more, never less.
- `applyAssuranceSelection(assessment, { target, relyingPartyProfile, schemaV02 })`
  is the last step of an assessment:
  - It assesses under the selected profile. `deriveAssuranceVerdict` is
    unchanged, including V-1.
  - It applies the L2 caller rule. When the target is L2 or above and
    `CALLER_AUTHENTICITY` is not `VERIFIED`, the verdict is capped at
    `INSUFFICIENT_EVIDENCE` with reason `CALLER_NOT_AUTHENTICATED_FOR_TARGET`.
  - It writes `intentrax.verification.assessment/0.2`, with
    `assurance_level`, `target_level`, `profile_source`, `completeness` and
    `decision_outcome` (`ALLOW`, `DENY` or `null`; 0.1's values, kept by owner decision 2026-12-02).

  Without a target or a relying-party profile it returns the 0.1 assessment
  unchanged.
- `assuranceStatement(assessment)` gives the one-line wording. A level is
  stated only with `VERIFIED_FOR_SCOPE`. Otherwise it reads, for example,
  `Target L3, not met: INSUFFICIENT_EVIDENCE (EFFECT_CONFIRMED: PENDING)`.

Parity with the Go verifier is pinned by
[`09-assurance-level-cases.json`](../../../docs/architecture/specs/vectors/09-assurance-level-cases.json).
To regenerate it, run
`node docs/architecture/specs/vectors/generate-assurance-cases.mjs`. To check
it for drift, add `--check`.

`test/verify-proof.test.mjs` runs `verify-proof` on signed fixtures that seal
a target (`test-fixtures/assurance-target/`, written by the Go
`sandbox-sample-proof-gen -assurance-target-fixtures-dir`). It must reproduce
`assurance-target-expected.json`, which the Go offline verifier writes and
checks (`engine/cmd/offline-proof-verifier`, `-update-assessment-fixtures`).

Run the tests with `node --test assurance/test/*.test.mjs`.
