# PNIP-0011 — Dimension Taxonomy

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

Each dimension is a predicate with:
- `type_uri`
- `params` (public)
- evidence expected at unseal time
- deterministic verification rules

---

## 1. time@v1

### Params
- `not_before` (optional, ISO8601 UTC)
- `not_after` (optional, ISO8601 UTC)

### Evidence
None.

### Verify
- Parse timestamps; fail if invalid.
- Require `now >= not_before` if set.
- Require `now <= not_after` if set.

---

## 2. secret@v1

### Params
- `kdf`: object with `algorithm` and parameters
- `verifier`: base64url-no-pad bytes
- `wrap`: `"hkdf-wrap"` (v1)

### Evidence
- `password` (string or bytes)

### Verify
- Compute DerivedKey using KDF params.
- Compute verifier; compare constant-time to expected.
- If mismatch: fail.

### Notes
This provides authorization and enables CEK wrapping.

---

## 3. identity@v1

### Params
- `pubkey`
- `sig_scheme` (e.g. `"secp256k1-schnorr"`, `"ed25519"`)
- `purpose` (string)

### Evidence
- signature over `challenge`

### Verify
- verify signature(pubkey, challenge)

### Notes
Identity may be authorize-only or participate in recipient encryption via extensions.

---

## 4. attest@v1

### Params
- `required` (k)
- `pubkeys` (array)
- `sig_scheme`

### Evidence
- list of `(pubkey, signature)` over `challenge`

### Verify
- validate signatures
- count unique valid sigs ≥ required

---

## 5. location@v1 (oracle-attested)

### Params
- `geohash` or region descriptor
- `radius_km`
- `oracle_pubkeys`
- `required` (k)
- `proof_schema`

### Evidence
- oracle-signed statement containing:
  - measured coordinates
  - timestamp
  - device nonce
  - envelope challenge

### Verify
- verify oracle signatures (threshold)
- verify coordinates within region constraint

### Important
Location cannot be proven trustlessly without an oracle/trusted hardware.

---

## 6. custom dimensions

### Params
- arbitrary

### Evidence
- arbitrary (defined by registry/type)

### Verify
- If type is unknown: fail that leaf.
- Policy MAY still succeed via AnyOf/QuorumOf.

---

## 7. Dimension References

When a `cek_access` entry refers to a specific dimension instance, it SHOULD use a stable reference scheme, e.g.:

- `secret#0` — first secret dimension in a deterministic traversal order
- or explicit IDs in dimension params: `id: "pin"`.

Implementations MUST define traversal order deterministically.

---
