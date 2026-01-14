# PNIP-0011 — N-Dimensional Sealing  
## Emergent Whitepaper: Sealed Objects, Policy Gates, and Programmable Unsealing

**Version:** 1.0 (Draft)  
**Date:** 2026-01-19

## Abstract

**N-Dimensional Sealing** is a portable cryptographic scheme that wraps arbitrary objects (“scrolls”) into **sealed envelopes** whose unsealing requires satisfying a **policy** composed from independent **dimensions** (time, secret, identity, attestations, location proofs, custom predicates).

The design separates:

1) **Authorization** — what must be true to unseal  
2) **Confidentiality** — how plaintext is hidden  
3) **Integrity & binding** — what ciphertext is tied to (preventing swaps/relocation)

This pattern mirrors Bitcoin’s Platonic form:

- **UTXO** = sealed object (locked capability)
- **Script** = policy gate (predicates)
- **Witness** = credentials (proof)
- **Spend** = unseal (unlock by satisfying policy)

But it is general: implementable in any language/runtime, usable for data vaults, identity systems, enterprise approvals, and recovery schemes.

---

## 1. Motivation: Why “Sealing” is a primitive

When systems mature, they converge on the same need:

- store sensitive state
- describe access conditions publicly
- reveal state only when conditions are satisfied
- prevent tampering and policy substitution

Traditional encryption does **confidentiality** but not structured **authorization**; access control does **authorization** but not strong portable confidentiality; and ad-hoc designs often fail at **binding** (cut-and-paste attacks).

Sealing fuses these into one object form.

---

## 2. The Platonic Forms

### Form A — The Sealed Object
A sealed object has:

- **Opaque body** (ciphertext)
- **Gate definition** (policy)
- **Proof** (credentials) presented to open it

### Form B — The Gate as Predicate
A policy is a predicate. It may be:

- **AllOf** (AND)
- **AnyOf** (OR)
- **QuorumOf** (threshold k-of-n)

### Form C — Dimensions as Independent Verifiers
Each dimension is independently verifiable:

- time windows (like CLTV/CSV)
- secrets (like hashlocks, but for decryption)
- identity signatures (CHECKSIG analogue)
- multi-party attestations (multisig analogue)
- oracle-attested context (location, device attestation, etc.)

### Form D — Binding as Anti-Relocation
A sealed object must be *bound* to its identity and policy.
Otherwise an attacker can transplant ciphertext under a weaker policy.

The spec uses a canonicalized **header challenge** that is included as:

- the AAD (additional authenticated data) for AEAD
- the challenge for signatures/attestations

---

## 3. The “Public Seal” correction

A “seal” with **no secret** must not use a fixed key.

- If it is truly public: store plaintext (optionally signed).
- If it is confidential: a CEK must be protected by an access mechanism.

Therefore the design uses **envelope encryption**:

- random per-object **CEK** encrypts the payload
- CEK is wrapped by mechanisms derived from policy dimensions

This is both modern and safe.

---

## 4. Why this is like Taproot (without being Bitcoin)

Bitcoin’s Taproot allows:

- **AND** conditions within a script path
- **OR** among paths, revealing only the path used

PNIP-0011 policy AST models the same:

- **AllOf** = AND
- **AnyOf** = OR
- **QuorumOf** = threshold

A future extension can add “policy privacy” (commit-to-policy, reveal-on-unseal) analogous to Taproot’s privacy properties.

---

## 5. Usecases (Ideal Forms)

### Vault
AllOf(time window, secret) — delayed access + password.

### Guardian recovery
AnyOf(
  AllOf(user identity, device secret),
  AllOf(delay, quorum(guardians))
)

### Enterprise treasury approvals
AllOf(quorum(executives), not_before(next_business_day))

### Oracle-bound context
AllOf(secret, oracle_attested(location))

---

## 6. What sealing is not

- It is not a full general-purpose VM.
- It cannot prove physical facts (like location) without an oracle or trusted hardware.
- It does not stop offline guessing if the password is weak (it only makes it expensive).

---

## 7. Implementation ethos

The implementation must be:

- deterministic
- canonicalized (RFC 8785 JCS)
- constant-time for secret comparisons
- strict about versioning and unknown dimensions
- explicit about algorithm parameters

Sealing is a “small kernel” primitive; complexity should live in extensions.

---
