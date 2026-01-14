# PNIP-0011 — N-Dimensional Sealing  
## Specification (Normative)

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

This document is normative. Keywords **MUST**, **SHOULD**, **MAY** are to be interpreted as in RFC 2119.

---

## 1. Overview

A *sealed envelope* wraps an inner object `M` (bytes) into a structured record `E` containing:

- a **policy** `P` expressed as a predicate AST
- **ciphertext** `C` produced via AEAD with per-object **CEK**
- one or more **CEK access entries** describing how CEK is recovered when policy is satisfied
- canonical binding via a **challenge** derived from the envelope header

Unsealing returns plaintext `M` if and only if:

1) policy is satisfied by provided credentials, and  
2) CEK can be recovered, and  
3) AEAD decryption succeeds under correct AAD binding.

---

## 2. Data Model

### 2.1 Inner Object
The inner object is treated as bytes. Implementations MAY store JSON by serializing to UTF-8.

### 2.2 Envelope
An envelope is a JSON object with fields defined in **DATA_FORMAT.md**.

### 2.3 Policy AST
Policy is one of:

- `AllOf([P1, P2, ...])`
- `AnyOf([P1, P2, ...])`
- `QuorumOf(k, [P1, P2, ...])`
- `Dim(Dimension)`

---

## 3. Canonicalization & Challenge

### 3.1 Canonical JSON
Canonicalization MUST use **RFC 8785 JSON Canonicalization Scheme (JCS)**.

### 3.2 Header
Define the *header* as the envelope JSON excluding:

- `ciphertext`
- any signatures included in `commitments` (if present)

### 3.3 Challenge
Let:

- `canonical_header = JCS(header)`
- `challenge = HASH("seal-challenge" || canonical_header)`

`HASH` is specified in `suite.hash`.

### 3.4 AAD Binding
AEAD encryption/decryption MUST use `challenge` as AAD (recommended and required for v1).

---

## 4. Cryptographic Structure (Envelope Encryption)

### 4.1 CEK
For encrypted envelopes, implementations MUST generate a random **CEK** of 32 bytes per envelope.

### 4.2 Payload Encryption
Let `nonce` be generated according to the AEAD scheme (12 bytes for required AEADs).

Compute:

- `ciphertext = AEAD_Encrypt(CEK, nonce, plaintext, aad=challenge)`

### 4.3 CEK Access Entries
The envelope MUST include a non-empty list `cek_access` if and only if the payload is encrypted.

Each entry describes a **Key Access Mechanism (KAM)** to recover CEK.  
At least one entry MUST be recoverable under some satisfiable policy path.

---

## 5. Policy Evaluation Semantics

### 5.1 Determinism
Policy evaluation MUST be deterministic. Dimension verifiers MUST return the same result given the same inputs.

### 5.2 Operators
- `AllOf`: succeed iff all children succeed
- `AnyOf`: succeed iff at least one child succeeds
- `QuorumOf(k)`: succeed iff successes ≥ k

### 5.3 Unknown Dimensions
If a dimension type is unknown:
- `Dim(unknown)` MUST fail verification.
- `AnyOf` MAY still succeed if another branch succeeds.
- `QuorumOf` counts unknown as failure.

---

## 6. Dimension Requirements

Dimension definitions and evidence requirements are specified in **DIMENSIONS.md**.

---

## 7. Algorithms

Crypto suites are specified in **CRYPTO_SUITES.md**.

---

## 8. Unsealing Algorithm (Normative)

Input: envelope `E`, credentials bundle `Creds`.

1) Parse JSON; ensure `version` supported.
2) Recompute `challenge` from canonical header.
3) Evaluate policy `P` using `Creds`, with `challenge` passed to verifiers.
   - If policy fails: return FAIL with decisive error.
4) Attempt CEK recovery:
   - Iterate `cek_access` entries; attempt each recovery method.
   - If none succeed: FAIL ("no key access satisfied").
5) Decrypt:
   - `plaintext = AEAD_Decrypt(CEK, nonce, ciphertext, aad=challenge)`
   - If FAIL: FAIL ("auth/decrypt failed").
6) Decode plaintext according to `inner.encoding`.
7) Return inner object.

---

## 9. Sealing Algorithm (Normative)

Input: plaintext inner object, policy `P`, optional initial credentials.

1) Build envelope header with:
   - inner metadata
   - policy
   - suite
   - random `salt`
2) Compute `challenge` from canonical header.
3) Generate random `CEK`.
4) Construct `cek_access` entries derived from policy dimensions.
5) Encrypt payload with AEAD using AAD=`challenge`.
6) Emit envelope with ciphertext, nonce, cek_access.

---

## 10. Versioning

- `version` MUST be present.
- Backwards-compatible additions MUST be optional fields.
- Incompatible changes MUST bump `version`.

---
