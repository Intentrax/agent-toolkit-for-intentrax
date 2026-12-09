# Caller authenticity (`sdk/typescript/caller`)

This module adds the optional `CALLER_AUTHENTICITY` assessment dimension from
[spec 04 §8](../../../docs/architecture/specs/04-caller-signed-requests.md),
including its 2026-11-28 amendments (§12). The dimension appears only when the
record's `admission_binding` seals a `caller_attestation`: a statement the
tenant's agent signed with its own `CALLER_REQUEST` key. Reports for other
proofs keep their dimensions unchanged.

```js
import { assessCallerAuthenticity } from "./caller/index.mjs";
const row = assessCallerAuthenticity(tenantID, admissionBinding, {
  directories,          // tenant key directory documents
  pinnedDirectoryHeads, // heads pinned out of band (PINNED_HEAD)
  directoryKeys,        // TENANT_KEY_DIRECTORY keys from published_key_set/1.2 (VOUCHED_BY_INTENTRAX)
});
```

The checks run in this order, and the first failure wins:

1. **Record-only checks**, which need no directory. Any failure here is `FAILED`:
   - the statement shape;
   - the tenant;
   - `admission_request_hash` against the record;
   - the audience, which defaults to the production one only (`allowedAudiences`; `verify-proof --caller-audience <url>` from 1.18.0);
   - the time rules: `expires_at` at most 300 s after `signed_at`, `signed_at` within 300 s of the record's `decided_at`, and `decided_at` before `expires_at`.
2. **Directory trust** at the record's sealed `tenant_key_directory_head`. It comes from a pinned head or a vouched directory key, by the same rules as approval evidence. A missing, untrusted or too-short snapshot gives `INSUFFICIENT_EVIDENCE`. Two trusted snapshots that disagree at the same `entry_seq` give `FAILED` (`TENANT_KEY_DIRECTORY_FORKED`).
3. **The key**:
   - registered for the tenant, else `INSUFFICIENT_EVIDENCE`;
   - its REGISTER entry hash, the `CALLER_REQUEST` purpose, the signature and the principal must match, else `FAILED`.
4. **Compromise**: a `KEY_COMPROMISE` revocation in any trusted snapshot gives `INSUFFICIENT_EVIDENCE` (`CALLER_KEY_REVOKED_COMPROMISED`).
5. **Key validity** at both the record's `decided_at` and the statement's `signed_at`. This covers the window, retirement and routine revocation. If it fails: `FAILED` (`CALLER_KEY_NOT_VALID_AT_SIGNING_TIME`).

When the dimension is `VERIFIED`, the result always carries the limitation `CALLER_KEY_CUSTODY_NOT_ATTESTED`. It adds `CALLER_KEY_VOUCHED_BY_INTENTRAX` when trust comes only from the Intentrax directory key.

The codes and their order are the shared Go/TS proposal in the session notes (`r2b-verifier-wire.md`). `verify-proof` uses it from 1.14.0, matching the Go verifier on whole exports from 1.18.0.

```
node --test caller/test/caller.test.mjs
```
