# PNIP-0011 — Crypto Suites

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

This document defines required and recommended crypto algorithms.

---

## 1. Required Primitives

Implementations MUST support:

- **AEAD**: at least one of:
  - `chacha20-poly1305-ietf` (key 32, nonce 12)
  - `aes-256-gcm` (key 32, nonce 12)

- **HKDF**: `hkdf-sha256`

- **KDF** (for secret dimension):
  - `argon2id` (RECOMMENDED)
  - `pbkdf2-hmac-sha256` (allowed for legacy)

- **Hash**:
  - `sha256` REQUIRED
  - `blake3` RECOMMENDED if available

---

## 2. Envelope Encryption (CEK)

For encrypted envelopes:

- Generate random CEK (32 bytes).
- Encrypt plaintext with AEAD using AAD = `challenge`.

`ciphertext = AEAD_Encrypt(CEK, nonce, plaintext, aad=challenge)`

---

## 3. Secret Dimension Key Wrapping (hkdf-wrap)

Given:

- `DerivedKey = KDF(password, salt, params)` (32 bytes)
- `envelope_salt` from envelope `salt`

Compute:

- `PRK = HKDF-Extract(envelope_salt, DerivedKey)`
- `KEK = HKDF-Expand(PRK, info="cek-wrap", L=32)`

Wrap CEK with KEK using AEAD:

- `wrapped_cek = AEAD_Encrypt(KEK, wrap_nonce, CEK, aad=challenge)`

Unwrap is AEAD decrypt.

---

## 4. Verifier Derivation

To validate passwords without storing DerivedKey:

- `Verifier = HASH("seal-verifier" || DerivedKey)`

Where HASH is `blake3` (preferred) or `sha256` if `blake3` is unavailable.

Compare verifiers in **constant time**.

---

## 5. Randomness Requirements

All randomness MUST be cryptographically secure:

- CEK (32 bytes)
- `salt` (16–32 bytes)
- AEAD nonces (12 bytes)
- wrap nonces (12 bytes)

---

## 6. Algorithm Agility

The suite MUST be explicit in the envelope.

Implementations SHOULD:
- allow upgrade policies
- support multiple suites concurrently

---
