# Security

Beebank implements defense-in-depth for sovereign data storage.

## Cryptographic Primitives

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| Key derivation | HKDF-SHA256 | Per-app salt, 256-bit output |
| Password hashing | Argon2id | 64 MiB, 3 iterations, 4 threads |
| Encryption | AES-256-GCM | 256-bit key, 96-bit nonce |
| Hashing | BLAKE3 / SHA-256 | 256-bit output |
| Signatures | Ed25519 | For attestations |

## App Isolation (HKDF)

Each app derives its own encryption key from the master key:

```
Master Key (from user passphrase)
    │
    ├─► HKDF("app-a", salt) → key_a (32 bytes)
    ├─► HKDF("app-b", salt) → key_b (32 bytes, DIFFERENT)
    └─► HKDF("app-c", salt) → key_c (32 bytes, DIFFERENT)
```

**Guarantee**: Two apps with the same master key **cannot read each other's data**.

## Threat Model

### Protected Against

| Threat | Mitigation |
|--------|------------|
| Filesystem access | AES-256-GCM encryption at rest |
| App A reads App B | HKDF-derived keys are different |
| Replay attacks | Random nonces per encryption |
| Ciphertext tampering | GCM authentication tag |
| Timing attacks | Constant-time comparisons |

### Not Protected Against

| Threat | Reason |
|--------|--------|
| Compromised device | Root access = game over |
| Master key compromise | All apps affected |
| Memory inspection | Keys in RAM during use |

## Platform Keychain

Seeds are stored in platform-native secure storage:

| Platform | Backend | Hardware |
|----------|---------|----------|
| iOS | Keychain Services | Secure Enclave |
| macOS | Keychain Services | Secure Enclave (if available) |
| Android | Android Keystore | StrongBox TEE |

## Sealing (PNIP-0011)

Sealed scrolls provide portable encryption with policy gates:

1. Random CEK (Content Encryption Key) generated per scroll
2. Plaintext encrypted with AES-256-GCM
3. CEK wrapped according to policy dimensions
4. Challenge = hash(policy + headers) used as AAD

See [docs/pnip-0011-sealing-docs/](docs/pnip-0011-sealing-docs/) for the full specification.

## Path Validation

All paths are validated to prevent traversal attacks:

- Must start with `/`
- No `..` segments
- No `//` sequences
- Alphanumeric, hyphens, underscores only

## Best Practices

### For Library Users

1. **Secure master key** - Derive from strong passphrase with Argon2id
2. **Unique app names** - Each app should have a distinct name for HKDF
3. **Handle errors** - Don't expose internal errors to users
4. **Lock on idle** - Clear sensitive data when not in use

### For Contributors

1. **No unsafe without justification** - Document all unsafe blocks
2. **Constant-time comparisons** - Use `subtle` crate for secrets
3. **Zeroize sensitive data** - Clear keys from memory
4. **Audit dependencies** - Run `cargo audit` regularly

## Vulnerability Disclosure

Report security vulnerabilities to: **security@obiverse.com**

- Do NOT open public GitHub issues for security bugs
- We will acknowledge within 48 hours
- Credit provided to reporters (if desired)

## Dependencies

| Library | Version | Purpose |
|---------|---------|---------|
| `aes-gcm` | 0.10 | Authenticated encryption |
| `argon2` | 0.5 | Password hashing |
| `hkdf` | 0.12 | Key derivation |
| `sha2` | 0.10 | SHA-256/512 |
| `blake3` | 1.5 | Fast hashing |
| `ed25519-dalek` | 2.1 | Signatures |
| `subtle` | 2.5 | Constant-time ops |
| `rand` | 0.8 | Cryptographic RNG |

## Audit Status

- [ ] Formal security audit (planned)
- [x] Cryptographic design review
- [x] Dependency audit (`cargo audit`)
