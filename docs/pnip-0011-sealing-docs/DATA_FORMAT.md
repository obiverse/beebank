# PNIP-0011 — Data Format (Canonical JSON)

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

This document defines the envelope fields and canonical encoding rules.

---

## 1. Canonical JSON (JCS)

All cryptographic commitments (challenge, signatures, etc.) MUST be computed over JSON canonicalized by **RFC 8785 (JCS)**.

Implementations MUST NOT:
- reorder fields arbitrarily when computing challenge
- include non-deterministic whitespace
- use float encodings that differ between runtimes

---

## 2. Binary Encoding

Binary fields MUST use **base64url without padding**.

Fields using base64url-no-pad:
- `salt`
- `nonce`
- `ciphertext`
- `cek_access[].wrapped_cek`
- dimension fields that store salts/verifiers

---

## 3. Envelope JSON Schema (v1)

Top-level fields:

- `version` (int, MUST be 1)
- `inner` (object)
  - `type` (string)
  - `key` (string OR `key_b64` for binary/injective encoding)
  - `encoding` ("json"|"bytes")
- `policy` (policy AST)
- `suite` (object)
  - `aead` (string)
  - `hash` (string)
  - `hkdf` (string)
- `salt` (base64url, 16–32 bytes)
- `nonce` (base64url, 12 bytes for required AEADs)
- `ciphertext` (base64url)
- `cek_access` (array)
- `meta` (object, optional)
- `commitments` (object, optional)

---

## 4. Policy AST Encoding

Represent policy nodes using one of these shapes:

- `{"all_of": [P1, P2, ...]}`
- `{"any_of": [P1, P2, ...]}`
- `{"quorum_of": {"k": <int>, "items": [P1, P2, ...]}}`
- `{"dim": {"type_uri": "<string>", "params": <object>}}`

---

## 5. CEK Access Entries

Each entry MUST include:
- `type_uri` (e.g. "secret-wrap@v1")
- fields required by that mechanism

### 5.1 secret-wrap@v1
- `dimension_ref` (string; stable pointer to the Secret dim instance)
- `wrap_suite` (object; AEAD scheme used to wrap CEK)
- `wrap_nonce` (base64url, 12 bytes)
- `wrapped_cek` (base64url)

### 5.2 none@v1
Indicates no encryption. In this case:
- `suite.aead` SHOULD be "none"
- `ciphertext` MUST contain plaintext bytes (base64url) OR `inner.encoding="json"` with plaintext stored separately.
(Choose one and standardize in your project; simplest is to still use `ciphertext` as base64url of plaintext.)

---

## 6. Challenge Definition (Repeat)

Compute `challenge` as:

- `canonical_header = JCS(header)`
- `challenge = HASH("seal-challenge" || canonical_header)`

The `header` excludes ciphertext and embedded signatures.

---

## 7. Example Envelope (Illustrative)

```json
{
  "version": 1,
  "inner": { "type": "9s/profile@v1", "key": "/vault/profile", "encoding": "json" },
  "policy": {
    "all_of": [
      { "dim": { "type_uri": "time@v1", "params": { "not_after": "2030-01-01T00:00:00Z" } } },
      { "dim": { "type_uri": "secret@v1", "params": {
        "kdf": { "algorithm": "argon2id", "memory_kb": 65536, "iterations": 3, "parallelism": 4, "salt": "..." },
        "verifier": "...",
        "wrap": "hkdf-wrap"
      } } }
    ]
  },
  "suite": { "aead": "chacha20-poly1305-ietf", "hash": "sha256", "hkdf": "hkdf-sha256" },
  "salt": "...",
  "nonce": "...",
  "ciphertext": "...",
  "cek_access": [
    {
      "type_uri": "secret-wrap@v1",
      "dimension_ref": "secret#0",
      "wrap_suite": { "aead": "chacha20-poly1305-ietf" },
      "wrap_nonce": "...",
      "wrapped_cek": "..."
    }
  ]
}
```

---
