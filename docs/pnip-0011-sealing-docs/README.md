# PNIP-0011 — N-Dimensional Sealing (Docs Pack)

This bundle contains a complete specification, whitepaper, and implementation guidance for **N-Dimensional Sealing** — a modern sealed-object / policy-gate package inspired by Bitcoin’s *locked capability* model (UTXO + Script + Witness).

**Date:** 2026-01-19  
**Status:** Draft v1.0 — Implementable, extension-friendly  
**Normative keywords:** MUST / SHOULD / MAY

## What’s inside

- **WHITEPAPER.md** — Treatise + “emergent” whitepaper explaining the philosophy and Platonic forms.
- **SPEC.md** — Normative spec: formats, algorithms, policy evaluation, and cryptographic binding.
- **DATA_FORMAT.md** — Canonical JSON encoding rules, schemas, and examples.
- **CRYPTO_SUITES.md** — AEAD/HKDF/KDF requirements and recommended defaults.
- **DIMENSIONS.md** — Dimension taxonomy (time/secret/identity/attestation/location/custom).
- **IMPLEMENTATION_GUIDE.md** — Practical engineering guidance (determinism, binding, edge cases).
- **THREAT_MODEL.md** — Explicit threat model, non-goals, and security requirements.
- **CONFORMANCE_TESTS.md** — Test vectors checklist and interoperability requirements.
- **EXAMPLES.md** — Platonic usecases and example policies (Taproot-like paths).

## License / Use

You may copy, modify, and implement this spec in any language.  
(If you want a formal license section, add your preferred license.)

## Quick Start (Conceptual)

1. Define a **Policy AST** (AllOf / AnyOf / QuorumOf / Dim).
2. Generate a per-object random **CEK** (content encryption key).
3. Encrypt plaintext with **AEAD(CEK, nonce, AAD=challenge)**.
4. Protect the CEK via one or more **CEK access mechanisms** derived from policy dimensions (secret-wrap, recipient-wrap, etc.).
5. Unseal by: recompute **challenge**, evaluate **policy**, recover **CEK**, decrypt.

---
