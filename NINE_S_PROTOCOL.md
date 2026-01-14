# 9S Protocol Specification

> 9S is the heartbeat of beewallet-core — a Plan 9-inspired namespace protocol where **everything is a Scroll** and **five operations rule them all**.
>
> **Status**: Frozen. The 5 operations will never change.
>
> **Version**: 0.2.2 (December 2024)

## Philosophy

The 9S protocol distills all data operations to their Platonic essence: **read**, **write**, **list**, **watch**, **close**. No sixth operation. No exceptions. Extension happens through new namespace implementations, not new verbs.

**Core insight**: By freezing the interface, we gain:
- **Composability** — namespaces stack like transparent sheets
- **Testability** — swap production storage with memory in one line
- **Portability** — same API across platforms, languages, and time

**9S transforms beewallet-core into a Universal Money OS** — mount different backends at paths and access everything through one crystalline interface.

---

## The Scroll: Universal Data Unit

A **Scroll** is the atom of 9S — every fact, every secret, every whisper travels as a Scroll.

```rust
pub struct Scroll {
    pub key: String,           // Path (the address)
    pub type_: String,         // Schema hint (the species)
    pub metadata: Metadata,    // Rich context (the soul)
    pub data: Value,           // JSON payload (the body)
}
```

### The Metadata: A Scroll's Memory

```rust
pub struct Metadata {
    // Timestamps — when things happened
    pub created_at: Option<String>,   // Birth
    pub updated_at: Option<String>,   // Last touch
    pub synced_at: Option<String>,    // Last sync with outside world
    pub expires_at: Option<String>,   // Death sentence (if any)

    // Lifecycle — the scroll's vital signs
    pub deleted: Option<bool>,        // Soft tombstone
    pub version: u64,                 // Monotonic heartbeat (1, 2, 3...)
    pub hash: Option<String>,         // Content fingerprint

    // Linguistic Model — the scroll speaks
    pub subject: Option<String>,      // Who acts ("user:alice")
    pub verb: Option<String>,         // What happens ("sends")
    pub object: Option<String>,       // To whom ("user:bob")
    pub tense: Option<Tense>,         // When (Past/Present/Future)

    // Taxonomic Model — the scroll's place in the kingdom
    pub kingdom: Option<String>,      // "financial", "content", "security"
    pub phylum: Option<String>,       // Major division
    pub class: Option<String>,        // "transaction", "note", "policy"

    // Extensions — custom metadata
    pub extensions: HashMap<String, Value>,
}
```

### Creating Scrolls

```rust
use beewallet_core::nine_s::{Scroll, Tense, kingdoms, verbs};
use serde_json::json;

// Simple scroll — just data and a path
let scroll = Scroll::new("/data/item", json!({"count": 42}));

// Typed scroll — data with identity
let scroll = Scroll::typed(
    "/contacts/alice",
    json!({"name": "Alice", "npub": "npub1..."}),
    "contacts/card@v1"
);

// Rich scroll — full semantic weight
let scroll = Scroll::new("/vault/notes/meeting", json!({
    "title": "Board Meeting",
    "content": "We decided to..."
}))
.set_type("vault/note@v1")
.with_subject("user:local")
.with_verb(verbs::CREATES)
.with_tense(Tense::Past)
.with_kingdom(kingdoms::CONTENT)
.with_class("note")
.with_extension("pinned", json!(true));
```

### Well-known Constants

```rust
// Types — scroll species
pub const GENERIC: &str = "scroll/generic@v1";
pub const NOTE: &str = "vault/note@v1";
pub const CONTACT: &str = "contacts/card@v1";
pub const MESSAGE: &str = "chat/message@v1";
pub const TX: &str = "wallet/tx@v1";
pub const LN_INVOICE: &str = "ln/invoice@v1";

// Kingdoms — major realms
pub const FINANCIAL: &str = "financial";   // Money flows here
pub const CONTENT: &str = "content";       // Thoughts live here
pub const SECURITY: &str = "security";     // Secrets sleep here
pub const SYSTEM: &str = "system";         // Machinery hums here

// Verbs — the actions of scrolls
pub const CREATES: &str = "creates";
pub const UPDATES: &str = "updates";
pub const DELETES: &str = "deletes";
pub const SENDS: &str = "sends";
pub const RECEIVES: &str = "receives";
```

---

## The Five Frozen Operations

### 1. Read — Retrieve Wisdom

```rust
fn read(&self, path: &str) -> Result<Option<Scroll>>
```

Fetch a scroll by its exact path. Returns `None` if the scroll doesn't exist — not an error, just absence.

```rust
if let Some(scroll) = store.read("/wallet/balance")? {
    println!("Balance: {}", scroll.data["sats"]);
}
```

### 2. Write — Inscribe a Scroll

```rust
fn write(&self, path: &str, data: Value) -> Result<Scroll>
fn write_scroll(&self, scroll: Scroll) -> Result<Scroll>
```

Create or update a scroll. Each write increments the version — a heartbeat proving the scroll lives.

```rust
// Write data (type defaults to "scroll/generic@v1")
let scroll = store.write("/settings/theme", json!("dark"))?;

// Write a pre-constructed scroll (preserves type and metadata)
let scroll = Scroll::typed("/ln/invoice/abc", data, "ln/invoice@v1");
store.write_scroll(scroll)?;
```

### 3. List — Survey the Realm

```rust
fn list(&self, prefix: &str) -> Result<Vec<String>>
```

Returns all paths under a prefix, respecting **segment boundaries** — no accidental captures.

```rust
let paths = store.list("/wallet")?;
// Returns: ["/wallet/balance", "/wallet/address", "/wallet/tx/123"]
```

**Security**: `/wallet/user` captures `/wallet/user/data` but **not** `/wallet/user_archive`.

### 4. Watch — Await Change

```rust
fn watch(&self, pattern: &str) -> Result<Receiver<Scroll>>
```

Subscribe to changes matching a glob pattern. The universe whispers when scrolls change.

```rust
let mut rx = store.watch("/wallet/**")?;

while let Some(scroll) = rx.recv() {
    println!("Changed: {}", scroll.key);
}
```

**Patterns**:
- `*` — matches one segment (`/wallet/*` matches `/wallet/balance`)
- `**` — matches any depth (`/wallet/**` matches `/wallet/tx/123/details`)

### 5. Close — Seal the Gates

```rust
fn close(&self) -> Result<()>
```

Release resources. After close, all operations return `Error::Closed`.

---

## The Store: Encrypted Sovereign Storage

The **Store** is the crown jewel of 9S — a file-backed, encrypted, auditable namespace where scrolls sleep in cryptographic safety.

### Cryptographic Isolation (HKDF)

**The revolutionary insight**: Each app gets its own encryption key, derived from a shared master key via HKDF-SHA256.

```text
Master Key (from user's passphrase)
    │
    ├─► HKDF("beewallet")     → key_beewallet (32 bytes)
    ├─► HKDF("nostr-client")  → key_nostr (32 bytes, DIFFERENT)
    └─► HKDF("lightning-app") → key_lightning (32 bytes, DIFFERENT)
```

**The guarantee**: Two apps with the same master key **cannot read each other's data**. Compromise one app, the others remain sealed.

### Opening a Store

```rust
use beewallet_core::nine_s::Store;
use beewallet_core::vault::crypto::derive_key;

// Forge the master key from user's passphrase
let master_key = derive_key(passphrase, &salt)?;

// Open your kingdom — HKDF derives the app-specific key internally
let store = Store::open("beewallet", &master_key)?;

// All operations encrypt/decrypt transparently
store.write("/secrets/seed", json!({"phrase": "..."}))?;
let scroll = store.read("/secrets/seed")?.unwrap();
```

### Directory Structure

```
~/.nine-s/                          ← The sovereign realm
  beewallet/                        ← Store::open("beewallet", &master_key)
    _scrolls/                         (AES-256-GCM encrypted JSON)
      wallet/
        balance.json.enc
        address.json.enc
    _history/                         (Plaintext patches for audit)
      wallet/balance/
        patches/
          00000001.json
          00000002.json
        anchors/
          abc123-1702847200000.json
  nostr-client/                     ← Store::open("nostr-client", &master_key)
    _scrolls/                         (Encrypted with DIFFERENT key!)
    _history/
```

### Environment Override

```bash
# Override default location for testing or multi-tenancy
NINE_S_ROOT=/custom/path myapp
```

---

## Patches: The River of Changes

Every write creates a **Patch** — a git-like diff that chains to its ancestors via content hashes. History is immutable; the past cannot be rewritten.

```rust
use beewallet_core::nine_s::{Scroll, patch::diff};

// Two states of a scroll
let old = Scroll::new("/doc", json!({"title": "Draft", "status": "wip"}));
let new = Scroll::new("/doc", json!({"title": "Final", "status": "published"}));

// Compute the patch (RFC 6902 JSON Patch)
let patch = diff::create("/doc", Some(&old), &new);
// Operations: [Replace("/title", "Final"), Replace("/status", "published")]

// Apply patch to recreate state
let result = diff::apply(&old, &patch)?;

// Verify the hash chain — integrity proven
assert!(diff::verify(Some(&old), &patch));
```

### Patch Structure

```rust
pub struct Patch {
    pub key: String,              // Scroll path
    pub ops: Vec<PatchOp>,        // RFC 6902 operations
    pub parent: Option<String>,   // Hash of previous state
    pub hash: String,             // Hash of new state
    pub timestamp: i64,           // Unix milliseconds
    pub seq: u64,                 // Sequence number (CSP-derived)
}

pub enum PatchOp {
    Add { path: String, value: Value },
    Remove { path: String },
    Replace { path: String, value: Value },
    Move { from: String, path: String },
    Copy { from: String, path: String },
    Test { path: String, value: Value },
}
```

### CSP Sequencing

Sequence numbers are derived from **filesystem state**, not in-memory counters — Tony Hoare's CSP principles applied to storage. Like Bitcoin's block height: count what exists, not what you remember.

```rust
// Sequence = count of existing patches + 1
// Two processes writing simultaneously get sequential numbers
// No collisions, no coordination needed
```

---

## Anchors: Frozen Moments in Time

An **Anchor** freezes a scroll's state at a point in time — an immutable checkpoint for versioning, rollback, and audit.

```rust
use beewallet_core::nine_s::{Scroll, anchor};

let scroll = Scroll::new("/config", json!({"version": 3}));

// Create an anchor — this moment is now eternal
let a = anchor::create(&scroll, Some("v3.0-release"));

// Verify integrity — the anchor hasn't been tampered
assert!(anchor::verify(&a));

// Compare anchors — do they capture the same truth?
let b = anchor::create(&scroll, Some("backup"));
assert!(anchor::equivalent(&a, &b));
```

### Store Operations for Time Travel

```rust
// View history — the river of patches
let patches = store.history("/wallet/balance")?;

// Create anchor — plant a flag in time
let anchor = store.anchor("/wallet/balance", Some("pre-payment"))?;

// List all anchors for a path
let anchors = store.anchors("/wallet/balance")?;

// Time travel — see the past (read-only)
let old_state = store.state_at("/wallet/balance", 2)?;

// Restore — bring the past to the present
store.restore("/wallet/balance", &anchor.id)?;
```

---

## Sealed Scrolls: Portable Encrypted Envelopes

**SealedScroll** lets you share scrolls securely — encrypted envelopes that travel as URIs.

```rust
use beewallet_core::nine_s::{Scroll, SealedScroll};

// Create and seal
let scroll = Scroll::typed("/notes/secret", json!({
    "title": "Secret Recipe",
    "content": "..."
}), "vault/note@v1");

let sealed = scroll.seal(Some("password123"))?;

// Share as URI
let uri = sealed.to_uri();
// => "beescroll://v1/eyJrZXkiOi..."

// --- On receiving device ---

let sealed = SealedScroll::from_uri(&uri)?;

if sealed.requires_password() {
    let scroll = sealed.unseal(Some("password123"))?;
    println!("Title: {}", scroll.data["title"]);
}
```

**Crypto**: AES-256-GCM + Argon2id key derivation. Optional password — without one, the scroll is obfuscated but not secure.

---

## The Kernel: Router of Realms

The **Kernel** manages mount points and routes operations to the correct namespace — a switchboard for sovereign data.

```rust
let kernel = Kernel::new();

// Mount different backends at different paths
kernel.mount_box("/memory", MemoryNamespace::new());
kernel.mount_box("/disk", FileNamespace::new("./data")?);
kernel.mount_box("/encrypted", store);  // Store implements Namespace

// Operations route by longest-prefix match
kernel.write("/memory/cache", json!("fast"))?;   // → MemoryNamespace
kernel.write("/disk/config", json!("slow"))?;    // → FileNamespace
kernel.write("/encrypted/secret", json!("safe"))?; // → Store
```

### Routing Rules

```
Mount table:
  /wallet     → NamespaceA
  /wallet/tx  → NamespaceB (more specific)
  /settings   → NamespaceC

kernel.read("/wallet/balance")  → NamespaceA, path="/balance"
kernel.read("/wallet/tx/123")   → NamespaceB, path="/123"
kernel.read("/settings/theme")  → NamespaceC, path="/theme"
```

**Security**: Segment boundary enforcement — `/wallet` captures `/wallet/tx` but **not** `/walletfoo`.

---

## Implementing Custom Namespaces

The Namespace trait is your contract with 9S:

```rust
pub trait Namespace: Send + Sync {
    fn read(&self, path: &str) -> Result<Option<Scroll>>;
    fn write(&self, path: &str, data: Value) -> Result<Scroll>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    fn watch(&self, pattern: &str) -> Result<Receiver<Scroll>>;
    fn close(&self) -> Result<()>;
}
```

### Example: Redis Namespace

```rust
pub struct RedisNamespace { client: Client, prefix: String }

impl Namespace for RedisNamespace {
    fn read(&self, path: &str) -> Result<Option<Scroll>> {
        let key = format!("{}{}", self.prefix, path);
        match redis::cmd("GET").arg(&key).query(&mut self.conn())? {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),  // Absence is not error
        }
    }

    fn write(&self, path: &str, data: Value) -> Result<Scroll> {
        let scroll = Scroll::new(path, data);
        let json = serde_json::to_string(&scroll)?;
        redis::cmd("SET").arg(self.key(path)).arg(&json).execute(&mut self.conn());
        Ok(scroll)
    }

    // ... list, watch, close
}
```

---

## Available Backends

| Backend | Spirit | Persistence |
|---------|--------|-------------|
| `MemoryNamespace` | **The Ephemeral** — fast, volatile, perfect for tests | No |
| `FileNamespace` | **The Scribe** — JSON files, atomic writes | Yes |
| `Store` | **The Vault** — encrypted, auditable, sovereign | Yes |

---

## Feature Flags

| Feature | Default | Purpose |
|---------|---------|---------|
| `std-channel` | Yes | Enables `watch()` with threading |
| `wallet` | No | Enables Store encryption (AES-256-GCM, HKDF) |

```toml
# Full sovereign stack (encrypted Store)
beewallet-core = { features = ["wallet"] }

# 9S only (no encryption, for lightweight clients)
beewallet-core = { default-features = false }

# WASM (no threading, watch() returns stub)
beewallet-core = { default-features = false, features = ["wallet"] }
```

---

## Security Model

### HKDF App Isolation

| Threat | Mitigation |
|--------|------------|
| App A reads App B's data | **Impossible** — different HKDF-derived keys |
| Filesystem access to encrypted scrolls | **Useless** — AES-256-GCM requires the key |
| Master key compromise | All apps affected (derive new master key) |
| Single app key leak | Only that app's data exposed |

### Path Traversal

All paths are validated:
- Must start with `/`
- No `..` segments allowed
- No `//` sequences
- Alphanumeric, hyphens, underscores only for app keys

---

## Comparison with Other Systems

| Feature | 9S | UNIX FS | REST | GraphQL |
|---------|----|---------|----- |---------|
| Operations | 5 frozen | Many | 4+ | Query-based |
| Watch | Built-in | inotify | WebSocket | Subscriptions |
| Composable | Yes (mount) | Yes | No | Schema stitching |
| Encryption | Built-in (Store) | No | TLS only | TLS only |
| App isolation | HKDF | Permissions | None | None |
| Audit trail | Patches | No | Logs | Logs |

---

**Version**: 0.2.2
**Frozen**: December 2024
**License**: MIT
