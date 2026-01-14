# PNIP-0011 — Examples & Platonic Usecases

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

---

## 1. PreventNow Envelope (Time + Secret)

Policy:

```json
{
  "all_of": [
    { "dim": { "type_uri": "time@v1", "params": { "not_after": "2030-01-01T00:00:00Z" } } },
    { "dim": { "type_uri": "secret@v1", "params": { "kdf": { "algorithm": "argon2id", "memory_kb": 65536, "iterations": 3, "parallelism": 4, "salt": "..." }, "verifier": "...", "wrap": "hkdf-wrap" } } }
  ]
}
```

Meaning: you need to be within time window AND know the password.

---

## 2. Guardian Recovery Vault (Taproot-like Paths)

Policy:

```json
{
  "any_of": [
    {
      "all_of": [
        { "dim": { "type_uri": "identity@v1", "params": { "pubkey": "userpk...", "sig_scheme": "secp256k1-schnorr", "purpose": "decrypt" } } },
        { "dim": { "type_uri": "secret@v1", "params": { "kdf": { "algorithm": "argon2id", "memory_kb": 65536, "iterations": 3, "parallelism": 4, "salt": "..." }, "verifier": "...", "wrap": "hkdf-wrap" } } }
      ]
    },
    {
      "all_of": [
        { "dim": { "type_uri": "time@v1", "params": { "not_before": "2026-02-01T00:00:00Z" } } },
        { "dim": { "type_uri": "attest@v1", "params": { "required": 2, "pubkeys": ["g1...", "g2...", "g3..."], "sig_scheme": "ed25519" } } }
      ]
    }
  ]
}
```

Meaning:
- normal path: user signature + secret
- recovery path: after delay, 2-of-3 guardians

---

## 3. Enterprise Approval Gate

Policy:

```json
{
  "all_of": [
    { "dim": { "type_uri": "time@v1", "params": { "not_before": "2026-01-20T09:00:00Z" } } },
    { "dim": { "type_uri": "attest@v1", "params": { "required": 3, "pubkeys": ["e1","e2","e3","e4","e5"], "sig_scheme": "secp256k1-schnorr" } } }
  ]
}
```

---

## 4. Oracle-Attested Location (Honest Physics)

Policy:

```json
{
  "all_of": [
    { "dim": { "type_uri": "secret@v1", "params": { "kdf": { "algorithm": "argon2id", "memory_kb": 65536, "iterations": 3, "parallelism": 4, "salt": "..." }, "verifier": "...", "wrap": "hkdf-wrap" } } },
    { "dim": { "type_uri": "location@v1", "params": { "geohash": "dr5ru", "radius_km": 2.0, "oracle_pubkeys": ["o1","o2","o3"], "required": 2, "proof_schema": "gps-attestation-v1" } } }
  ]
}
```

---

## 5. Mapping to Bitcoin Forms

- `policy` ↔ Script predicate
- `credentials` ↔ witness data
- `challenge` ↔ sighash / message committed to
- `AnyOf` ↔ Taproot script-path selection
- `QuorumOf` ↔ multisig/threshold

---
