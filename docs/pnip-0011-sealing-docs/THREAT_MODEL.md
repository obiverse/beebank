# PNIP-0011 — Threat Model

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

---

## 1. Assets

- Inner plaintext (confidentiality)
- Policy correctness (authorization)
- Envelope integrity (tamper resistance)
- Binding (anti-relocation)
- Credential privacy (passwords, private keys)

---

## 2. Adversaries

- Passive observer: can read envelopes, cannot modify.
- Active attacker: can modify envelopes, swap policies, replay data.
- Offline attacker: can brute-force password guesses.
- Compromised device attacker: can capture credentials at runtime.
- Oracle attacker (for location dims): can forge/lie unless oracle threshold holds.

---

## 3. Security Goals

- Without satisfying policy, attacker cannot recover plaintext.
- Any tampering with policy/header causes unseal failure (binding via challenge/AAD).
- Credentials cannot be replayed across envelopes (signatures bound to challenge).
- CEK wrapping ensures confidentiality under secret/recipient mechanisms.

---

## 4. Non-goals

- Prevent offline guessing of weak passwords (mitigate with Argon2id).
- Prove physical facts without trusted oracles.
- Protect against fully compromised host/device.

---

## 5. Controls

- AEAD integrity and confidentiality for payload
- Challenge binding as AAD and signature message
- Argon2id for password hardening
- Constant-time compares for verifiers
- Deterministic canonical JSON and traversal

---

## 6. Recommended Operational Practices

- Encourage high-entropy secrets or device keychain integration
- Rotate KDF parameters over time
- Prefer identity-based wrapping for higher assurance
- Use threshold oracles for context proofs

---
