# Beebank

**Beebank** is the 9S scroll substrate — a Plan 9-inspired namespace protocol where everything is a Scroll and five operations rule the interface.

## What is 9S?

9S distills all data operations to five frozen verbs:

| Verb | Signature | Purpose |
|------|-----------|---------|
| `read` | `(path) → Scroll?` | Retrieve a scroll |
| `write` | `(path, data) → Scroll` | Create or update |
| `list` | `(prefix) → [paths]` | List paths under prefix |
| `watch` | `(pattern) → Stream` | Subscribe to changes |
| `close` | `() → ()` | Release resources |

No sixth operation. No exceptions. Extension happens through namespaces, not new verbs.

## Crates

| Crate | Purpose |
|-------|---------|
| `nine-s-core` | Scrolls, paths, watches, metadata (WASM-compatible) |
| `nine-s-store` | Encrypted storage, keychain, sealing, effects |
| `nine-s-kernel` | Mount table, routing, watch fan-out |
| `nine-s-shell` | Namespace composition |
| `nine-s-ffi` | C ABI for mobile integration |

## Quickstart

```bash
# Build
cargo build

# Run tests
cargo test --all --all-features

# Run examples
cargo run -p nine-s-kernel --example hello
cargo run -p nine-s-kernel --example multi_mount
```

## Usage

```rust
use nine_s_store::Store;

// Open encrypted store
let store = Store::open("myapp", &master_key)?;

// Write a scroll
store.write("/config/theme", json!("dark"))?;

// Read it back
let scroll = store.read("/config/theme")?.unwrap();
println!("Theme: {}", scroll.data);

// Watch for changes
let mut rx = store.watch("/config/**")?;
while let Some(scroll) = rx.recv().await {
    println!("Changed: {}", scroll.key);
}
```

## Features

- **Encrypted storage** - AES-256-GCM with HKDF app isolation
- **Platform keychain** - iOS Keychain, Android Keystore integration
- **Sealing protocol** - PNIP-0011 for portable encrypted envelopes
- **Audit trail** - Immutable patch history with content hashes
- **Time travel** - Anchors and state restoration

## Security

All scrolls in the Store are encrypted at rest:

- **Key derivation**: HKDF-SHA256 derives per-app keys from master key
- **Encryption**: AES-256-GCM with random nonces
- **App isolation**: Different apps cannot read each other's data
- **Keychain**: Platform-native secure storage for seeds

See [SECURITY.md](SECURITY.md) for the full security model.

## Documentation

| Document | Description |
|----------|-------------|
| [docs/NINE_S_PROTOCOL.md](docs/NINE_S_PROTOCOL.md) | Complete protocol specification |
| [docs/pnip-0011-sealing-docs/](docs/pnip-0011-sealing-docs/) | Sealing protocol (encrypted envelopes) |

## Environment

```bash
# Override storage location (default: ~/.nine-s)
NINE_S_ROOT=/custom/path cargo run
```

## License

MIT OR Apache-2.0
