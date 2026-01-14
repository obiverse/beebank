9S Implementation Manual
========================

This manual is a code-first guide to the 9S Rust workspace. It mirrors the
crate layout and points to the exact files where behavior lives.

Table of Contents
-----------------
1. Layout and Reading Order
2. Core Concepts
3. Crate Map (isomorphic to code)
4. Data Flow (read/write/list/watch)
5. Store Filesystem Layout
6. History, Anchors, Restore
7. Kernel Routing
8. Extension Points

1) Layout and Reading Order
---------------------------
- Start with the protocol: `NINE_S_PROTOCOL.md`
- Architecture intent: `docs/ARCHITECTURE.md`
- Design decisions: `docs/DECISIONS.md`
- Core types: `crates/nine-s-core/src/*`
- Store persistence: `crates/nine-s-store/src/*`
- Kernel routing: `crates/nine-s-kernel/src/*`
- FFI surface: `crates/nine-s-ffi/src/lib.rs`

2) Core Concepts
----------------
- Scroll: the universal data unit (`crates/nine-s-core/src/scroll.rs`)
- Metadata: timestamps, semantic fields, versioning (`crates/nine-s-core/src/metadata.rs`)
- Namespace: five frozen operations (`crates/nine-s-core/src/namespace.rs`)
- Path rules: strict, segment-boundary aware (`crates/nine-s-core/src/path.rs`)
- Watch patterns: `*` and `**` globbing (`crates/nine-s-core/src/watch.rs`)

3) Crate Map (isomorphic to code)
---------------------------------
nine-s-core
- `constants.rs`   Well-known types/verbs/kingdoms
- `errors.rs`      Shared error enum and helpers
- `metadata.rs`    Metadata structure + builder helpers
- `namespace.rs`   Namespace trait (read/write/list/watch/close)
- `path.rs`        Path validation + prefix helpers
- `scroll.rs`      Scroll struct + constructors
- `watch.rs`       WatchPattern parsing + channel types

nine-s-store
- `backend.rs`     Filesystem layout, NINE_S_ROOT handling, stored scroll format
- `store.rs`       Store implementation (persistence, encryption, history, anchors)
- `crypto.rs`      HKDF + AES-GCM helpers (wallet feature)
- `history.rs`     JSONL-backed patch history log
- `patch.rs`       RFC 6902 patch operations with diff/apply/verify
- `anchor.rs`      Anchor snapshots (root hash + seq)
- `sealed.rs`      Sealed scroll URIs (beescroll://v1) with envelope version + timestamp

nine-s-kernel
- `kernel.rs`      Mount table + Namespace routing + watch fan-out
- `mount.rs`       MountTable with priority resolution and boundary checks
- `router.rs`      Mount resolution helper + error mapping

nine-s-ffi
- `lib.rs`         FFI surface for store + kernel handles and watch streams
- `cbindgen.toml`  Header generation configuration
- `include/nine_s.h`  C header for the FFI surface
- `scripts/gen_header.sh`  Regenerate headers with cbindgen
  - Watch helpers: `nine_s_watch_next`, `nine_s_watch_next_try`, `nine_s_watch_next_timeout`
  - Error codes: `nine_s_last_error_code` + `NineSErrorCode`

4) Data Flow (read/write/list/watch)
------------------------------------
Write:
1. Validate path (`crates/nine-s-core/src/path.rs`)
2. Store builds a Scroll + version + hash (`crates/nine-s-store/src/store.rs`)
3. Optional encryption (`crates/nine-s-store/src/crypto.rs`)
4. Persist as StoredScroll (`crates/nine-s-store/src/backend.rs`)
5. Append patch history (`crates/nine-s-store/src/history.rs`)
6. Notify watchers (`crates/nine-s-store/src/store.rs`)

Read:
1. Backend reads StoredScroll (`crates/nine-s-store/src/backend.rs`)
2. Decrypt if needed (`crates/nine-s-store/src/store.rs`)
3. Return Scroll to caller

List:
1. Backend walks the data directory and maps files back to keys
2. Prefix filtering uses segment boundaries (`crates/nine-s-core/src/path.rs`)

Watch:
1. Store tracks watchers and emits Scrolls on matching writes
2. Kernel fans out watches across mounts and rewrites keys to global paths

5) Store Filesystem Layout
--------------------------
Root resolution:
- If `NINE_S_ROOT` set: use it
- Else if `HOME` set: use `$HOME/.nine-s`
- Else: use `./.nine-s`

Per-app layout:
- `<root>/<app>/scrolls/.../scroll.json` stores each scroll
- `<root>/<app>/history/patches.jsonl` stores patch history
- `<root>/<app>/anchors/*.json` stores anchors

Stored scroll format:
- `encoding: plain` -> embeds `Scroll` directly
- `encoding: encrypted` -> base64 nonce + ciphertext
  (see `crates/nine-s-store/src/backend.rs`)

6) History, Anchors, Restore
----------------------------
- Each write appends a history entry (path + patch + sequence).
- Patch ops follow RFC 6902 (add/remove/replace/move/copy/test); array diffs
  use an LCS-based strategy for fewer ops.
- `Store::anchor()` hashes current state and writes an Anchor.
- `Store::restore(anchor_id)` replays history up to the anchor sequence,
  clears data, and rewrites the reconstructed scrolls.

7) Kernel Routing
-----------------
- Kernel finds the longest mounted prefix and rewrites the path.
- Read/write/list/watch delegate into the mounted namespace and translate
  keys back to global paths.
- Implementation lives in `crates/nine-s-kernel/src/kernel.rs`.

8) Extension Points
-------------------
- Replace patch format with full RFC 6902 (`crates/nine-s-store/src/patch.rs`)
- Add filesystem backend optimizations (`crates/nine-s-store/src/backend.rs`)
- Implement mount/priority policies (`crates/nine-s-kernel/src/mount.rs`)
- Define the FFI boundary (`crates/nine-s-ffi/src/lib.rs`)
