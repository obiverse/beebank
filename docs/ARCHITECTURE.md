# 9S Rust Implementation – Architecture Blueprint

Version: 2024-12-18  
Status: Draft (Phase 1)

This document captures the target architecture for the Rust implementation of the 9S protocol described in `NINE_S_PROTOCOL.md`. It guides the phased build-out from a clean repository to a fully functional stack.

---

## 1. Crate & Workspace Layout

```
beewallet-nine-s
├─ Cargo.toml (workspace)
├─ crates/
│  ├─ nine-s-core/        # Scroll types, Metadata, Namespace trait, watch primitives
│  ├─ nine-s-store/       # Encrypted Store, patches, anchors, sealed scrolls
│  ├─ nine-s-kernel/      # Mount table, routing, namespace registry
│  └─ nine-s-ffi/         # (Later) C FFI bindings for host apps
└─ examples/              # Integration demos and smoke tests
```

### Workspace rationale
- **Isolation**: Core abstractions stay lightweight and `no_std` friendly; store-specific crypto and filesystem logic live separately behind feature gates.
- **Reuse**: Host apps can depend only on the crates they need (e.g., WASM client pulls `nine-s-core` while desktop wallet pulls all).
- **FFI readiness**: Dedicated crate keeps unsafe bindings out of core logic.

---

## 2. Module Breakdown

### `nine-s-core`
| Module | Purpose |
|--------|---------|
| `scroll` | `Scroll`, builder APIs, serde support, typed constants |
| `metadata` | `Metadata`, enums (`Tense`), taxonomy helpers |
| `constants` | Well-known types/kingdoms/verbs |
| `namespace` | `Namespace` trait, `WatchPattern`, `WatchEvent`, shared error types |
| `watch` | Channel abstractions with `std-channel` feature for `std::sync::mpsc` and a stub for `no_std` |
| `errors` | Unified error enum (`NineSError`) with conversions |
| `utils` | Path validation, glob matcher, version counters |

### `nine-s-store`
| Module | Purpose |
|--------|---------|
| `store` | Public `Store` struct implementing `Namespace` |
| `crypto` | HKDF derivation, AES-256-GCM encryption/decryption, Argon2id KDF |
| `backend` | Filesystem layout management, `NINE_S_ROOT` override |
| `patch` | RFC 6902 diff/apply/verify |
| `history` | Patch sequencing (CSP), anchor creation/verification |
| `sealed` | `SealedScroll` encoding/decoding to URIs |

### `nine-s-kernel`
| Module | Purpose |
|--------|---------|
| `kernel` | Mount table, prefix routing, lifecycle management |
| `mount` | `MountHandle`, priority resolution, boundary enforcement |
| `router` | Dispatch helpers for operations, error translation |

### `nine-s-ffi` (phase ≥6)
Wraps kernel/store APIs behind `extern "C"` functions for mobile/desktop hosts. Uses `cbindgen` to emit headers.

---

## 3. Feature Flags

| Flag | Scope | Default | Notes |
|------|-------|---------|-------|
| `std-channel` | `nine-s-core` | `true` | Enables real watch channels; when `false` we expose no-op receivers |
| `wallet` | `nine-s-store` | `false` | Pulls in AES-256-GCM + Argon2id for encrypted storage |
| `ffi` | `nine-s-ffi` | `false` | Builds the FFI crate; depends on `cdylib` target |

Feature dependencies:
- `nine-s-store` automatically enables `wallet` when `default-features = true`.
- `nine-s-kernel` re-exports `std-channel` to ensure watch streams work when kernels are used standalone.

---

## 4. External Dependencies (initial set)

| Crate | Usage |
|-------|-------|
| `serde`, `serde_json` | Scroll data payloads and metadata serialization |
| `thiserror` | Error enums |
| `regex-lite` or `globset` | Path + watch pattern enforcement |
| `ring` or `aes-gcm` + `hkdf` | AES-256-GCM encryption, HKDF |
| `argon2` | Argon2id password-based key derivation |
| `sha2`, `blake3` | Hashing patches & anchors |
| `tokio` (optional) | Async watch adapters (future phase) |
| `parking_lot` | Lightweight locking for Store/Kernel |

Exact selections will be finalized during Phase 2 after evaluating licensing and `no_std` compatibility.

---

## 5. Data & Control Flow

1. **Ingress**: Calls enter via `Kernel` (if mounted) or directly through a `Namespace` (e.g., `Store`).
2. **Namespace resolution**: Kernel resolves the longest mount prefix, rewrites the path, and delegates to the namespace implementation.
3. **Store operations**:
   - Paths validated (`utils::path`).
   - Scroll serialized via `serde_json`.
   - Encryption layer (if `wallet`) wraps JSON blob; otherwise stored plaintext.
   - Writes emit patch diff + append history entry before sealing transactions.
4. **Watch**: Namespaces emit `Scroll` snapshots into watch channels; Kernel multiplexes watchers per mount.
5. **Anchors & restore**: `store.anchor()` captures the current scroll hash + metadata; `restore()` replays history up to anchor ID, ensuring immutability.
6. **SealedScroll**: Scroll serialized + encrypted + base64 URL encoded; URIs follow `beescroll://v1/<payload>`.

---

## 6. Phase Deliverables

| Phase | Deliverable |
|-------|-------------|
| 1 | This architecture doc + requirements review |
| 2 | Cargo workspace, crate stubs, CI configuration, dependency lock |
| 3 | Core data structures + unit tests for Scroll/Metadata/path validation |
| 4 | Namespace trait, Memory/File namespaces, watch plumbing w/ tests |
| 5 | Store implementation with encryption, patches, anchors, sealed scrolls, history tests |
| 6 | Kernel routing, integration tests, FFI scaffold, documentation & examples |

Each phase should end with tests (unit/integration) and updated docs.

---

## 7. Decisions / Open Questions

1. **Crypto backend**: Chosen `aes-gcm` + `hkdf` (with `argon2` for password KDF). See `docs/DECISIONS.md`.
2. **Async story**: Keep sync `watch()` channels with optional async adapters later. See `docs/DECISIONS.md`.
3. **FFI surface**: Handle-based C ABI with JSON string payloads; header generated via cbindgen. Host language bindings remain open.
4. **Testing harness**: Consider property-based tests (e.g., `proptest`) for diff/patch verification.

---

Prepared by: Codex (Phase 1)  
Next step: initialize Cargo workspace and scaffold crates per layout.
