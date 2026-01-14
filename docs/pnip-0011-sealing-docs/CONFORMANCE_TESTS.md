# PNIP-0011 — Conformance Tests

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

This file defines required interoperability tests. A compliant implementation MUST pass these behaviors.

---

## 1. Core Tests (Mandatory)

### T1 — Secret-only seal/unseal
- Seal JSON payload under `secret@v1` policy.
- Unseal with correct password succeeds.
- Wrong password fails with `PolicyNotSatisfied` or `InvalidEvidence`.

### T2 — Time window enforcement
- Seal with `time@v1` not_after in the past → unseal fails as expired.
- Seal with not_before in the future → unseal fails as not yet valid.

### T3 — Policy swap tamper
- Seal an envelope; then alter the policy field without re-encrypting.
- Unseal MUST fail with `DecryptFailed` (AAD/challenge mismatch) or equivalent.

### T4 — Relocation tamper
- Change `inner.key` in header; keep ciphertext same.
- Unseal MUST fail.

### T5 — Missing cek access
- Encrypted envelope with empty `cek_access` MUST be rejected as invalid format.

---

## 2. Signature Tests (If identity@v1 supported)

### T6 — Signature bound to challenge
- Provide signature for envelope A and reuse on envelope B → MUST fail.

### T7 — Attestation quorum
- For k-of-n:
  - fewer than k valid sigs fails
  - at least k valid sigs succeeds

---

## 3. Negative / Robustness

### T8 — Unknown dimension type
- Policy with unknown dim should fail that leaf.
- AnyOf with alternate satisfiable branch may still succeed.

### T9 — Invalid canonicalization
- Envelopes relying on non-canonical JSON order MUST still verify because implementation re-canonicalizes before computing challenge.

---

## 4. Suggested Test Vector Strategy

To build stable cross-language vectors:

- Fix suite (sha256 + chacha20poly1305)
- Fix test passwords
- Use fixed salt/nonce values in test fixtures (NOT in production)
- Provide canonical header string as a fixture
- Provide expected challenge as hex fixture

---
