# PNIP-0011 — Implementation Guide

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

This is a practical guide to implement PNIP-0011 safely and interoperably.

---

## 1. Golden Rule: Bind Everything to the Challenge

Use `challenge` as:

- AEAD AAD (payload encryption and CEK wrapping)
- signature/attestation message

This prevents:
- policy swapping
- ciphertext relocation
- signature replay across envelopes

---

## 2. Deterministic Policy Traversal

You need deterministic ordering for:

- generating `dimension_ref` IDs (e.g., `secret#0`)
- stable behavior across languages

Recommendation:
- traverse policy in pre-order (node, then children left-to-right)
- assign incremental counters per dimension type

---

## 3. Canonical JSON (JCS) Implementation Notes

- Use a known-good JCS library.
- Do not “pretty print” or rely on runtime JSON ordering.
- Ensure floating-point values are avoided in security-critical params; if unavoidable, specify exact JCS encoding.

---

## 4. AEAD Nonce Handling

- Nonce MUST be random or safely unique per key.
- For simplicity: generate random 12-byte nonce.

Do the same for wrap nonces.

---

## 5. Password Verifiers

- Store verifiers, not DerivedKey.
- Compare verifiers constant-time.
- Make sure Argon2 parameters are actually used.

---

## 6. Do NOT implement a “public seal” by using a fixed key

If data is public:
- store plaintext (optionally signed)
If data is confidential:
- encrypt with random CEK, and provide a CEK access mechanism

A global fixed key defeats confidentiality.

---

## 7. Avoid lossy identity encodings

If you bind to `inner.key`, do not transform it with ambiguous replacements.
Prefer:
- store `inner.key` as-is
- or store a `key_b64` bytes encoding of the original identifier

---

## 8. Error Taxonomy (Recommended)

Return structured errors:

- `UnsupportedVersion`
- `InvalidFormat`
- `PolicyNotSatisfied`
- `UnknownDimensionType`
- `MissingEvidence`
- `InvalidEvidence`
- `NoKeyAccessSatisfied`
- `DecryptFailed`
- `Expired`
- `NotYetValid`

---

## 9. Extensibility Patterns

- Dimensions are registered by `type_uri`.
- Custom dims should declare:
  - evidence schema
  - deterministic verify function
- For future policy privacy, add:
  - commitment to policy + reveal branch at unseal.

---
