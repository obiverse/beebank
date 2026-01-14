9S Design Decisions
===================

This document captures decisions that affect the architecture and API.

Crypto Backend
--------------
Decision: use `aes-gcm` + `hkdf` (and `argon2` for password-derived keys).

Why:
- Works in `no_std` contexts and is widely supported.
- Keeps crypto dependencies explicit and auditable.
- Already used by `crates/nine-s-store/src/crypto.rs`.

Async Watch Strategy
--------------------
Decision: default to sync channels (`std::sync::mpsc`) and keep async
integration optional.

Why:
- Keeps core and kernel simple and portable.
- Aligns with the frozen 5-op interface.
- Async adapters can be layered via feature flags in the future.

FFI Surface
-----------
Decision: use handle-based APIs returning JSON strings, with thread-local
last-error retrieval.

Why:
- Simple cross-language boundary with minimal data marshaling.
- Keeps Scroll serialization identical to Rust and wire formats.

Sealed Scroll Versioning
------------------------
Decision: sealed scrolls use an envelope with `version` and `created_at_ms`.
Legacy payloads without envelopes decode as version 0 and can be migrated via
`SealedScroll::migrate_to_latest`.

Why:
- Preserves backward compatibility for older URIs.
- Enables future changes without breaking the URI prefix.
