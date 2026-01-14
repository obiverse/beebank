//! # Nine-S Shell
//!
//! The declarative shell over 9S. This is the **sole interface** clients need.
//!
//! ## Design Philosophy (OCaml-inspired)
//!
//! - **Abstract type**: `Shell` is opaque; internal machinery (kernel, store, mounts) is hidden
//! - **Signature constraint**: Only five verbs are exported: `get`, `put`, `all`, `on`, `drop`
//! - **Information hiding**: Clients cannot access or depend on internals
//! - **Functional for queries**: `get` and `all` are pure reads
//! - **Imperative for mutation**: `put` changes state
//!
//! ## The Five Verbs
//!
//! | Shell | 9S Operation | Purpose |
//! |-------|--------------|---------|
//! | `get` | read | Retrieve a scroll |
//! | `put` | write | Store a scroll |
//! | `all` | list | Enumerate paths |
//! | `on`  | watch | Subscribe to changes |
//! | `drop`| close | Release resources |
//!
//! ## Example
//!
//! ```ignore
//! let shell = Shell::open("myapp", &[])?;
//! shell.put("/notes/1", json!({"title": "Hello"}))?;
//! let scroll = shell.get("/notes/1")?;
//! shell.drop()?;
//! ```

mod shell;

pub use shell::Shell;

/// Re-export core types that clients need.
pub mod prelude {
    pub use nine_s_core::prelude::*;
    pub use crate::Shell;
}
