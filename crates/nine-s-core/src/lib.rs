//! Core 9S abstractions: Scrolls, metadata, namespaces, errors, and watch helpers.

pub mod constants;
pub mod errors;
pub mod metadata;
pub mod namespace;
pub mod path;
pub mod scroll;
pub mod watch;

/// Convenient re-exports for crate users.
pub mod prelude {
    #[allow(unused_imports)]
    pub use crate::constants::*;
    pub use crate::errors::{NineSError, NineSResult};
    pub use crate::metadata::{Metadata, Tense};
    pub use crate::namespace::{Namespace, NamespaceResult};
    pub use crate::path;
    pub use crate::scroll::Scroll;
    pub use crate::watch::WatchPattern;
}
