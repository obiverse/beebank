9S System Hexad (Zero to Hero)
==============================

This is a one-page, hexad-mode guide to the 9S Rust system. It is isomorphic
to the code layout and mirrors the design from protocol to deployment.

Hexad 1 — Philosophy + Protocol
-------------------------------
- Everything is a Scroll.
- Five frozen ops: read, write, list, watch, close.
- Source: `NINE_S_PROTOCOL.md`

Hexad 2 — Core Data Model (the atom)
------------------------------------
- Scroll = key + type + metadata + JSON payload.
- Metadata = timestamps, semantic fields, taxonomy, version, hash.
- Source: `crates/nine-s-core/src/scroll.rs`, `crates/nine-s-core/src/metadata.rs`

Hexad 3 — Core Contract (the interface)
---------------------------------------
- Namespace defines the five ops.
- Path rules enforce boundaries and safety.
- WatchPattern implements `*` and `**`.
- Source: `crates/nine-s-core/src/namespace.rs`,
  `crates/nine-s-core/src/path.rs`,
  `crates/nine-s-core/src/watch.rs`

Hexad 4 — Store (persistence + history)
---------------------------------------
- Filesystem backend rooted at `NINE_S_ROOT`.
- Stored scrolls are plain or encrypted.
- Patch history is JSONL.
- Anchors snapshot root hash + sequence for restore.
- Source: `crates/nine-s-store/src/backend.rs`,
  `crates/nine-s-store/src/store.rs`,
  `crates/nine-s-store/src/history.rs`,
  `crates/nine-s-store/src/anchor.rs`,
  `crates/nine-s-store/src/patch.rs`

Hexad 5 — Kernel (composition layer)
------------------------------------
- Mount table routes by longest prefix.
- Keys are rewritten in/out of mounts.
- Watch fan-out multiplexes across mounts.
- Source: `crates/nine-s-kernel/src/kernel.rs`

Hexad 6 — Expansion Path (hero path)
------------------------------------
- Sealed scroll URIs, richer patching, and mount policies.
- FFI bindings and headers for host apps.
- Examples and integration tests for end-to-end flows.
- Source: `docs/ARCHITECTURE.md`, `docs/MANUAL.md`

One-Page Diagram (isomorphic to code)
-------------------------------------
```mermaid
flowchart TD
  P[NINE_S_PROTOCOL.md] --> C[nine-s-core]
  C --> S[nine-s-store]
  C --> K[nine-s-kernel]
  C --> F[nine-s-ffi]
  S --> B[backend.rs\nNINE_S_ROOT layout]
  S --> H[history.rs\nJSONL patch log]
  S --> A[anchor.rs\nsnapshot + restore]
  S --> X[sealed.rs\nbeescroll://v1]
  K --> R[kernel.rs\nmount routing + watch]
  F --> L[lib.rs\nFFI surface]

  subgraph Core
    C1[scroll.rs]
    C2[metadata.rs]
    C3[namespace.rs]
    C4[path.rs]
    C5[watch.rs]
  end
  C --> C1
  C --> C2
  C --> C3
  C --> C4
  C --> C5
```
