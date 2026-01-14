//! Namespace trait definition and related helper types.

use serde_json::Value;

use crate::errors::{NineSError, NineSResult};
use crate::scroll::Scroll;
use crate::watch::{WatchPattern, WatchReceiver};

/// Convenience alias for namespace results.
pub type NamespaceResult<T> = NineSResult<T>;

/// Trait implemented by every 9S namespace backend.
pub trait Namespace: Send + Sync {
    /// Retrieve a scroll by its exact path. Returns `Ok(None)` when the path is
    /// absent.
    fn read(&self, path: &str) -> NamespaceResult<Option<Scroll>>;

    /// Write raw JSON data to a path. Implementations should validate the path,
    /// bump metadata versions, and return the stored scroll.
    fn write(&self, path: &str, data: Value) -> NamespaceResult<Scroll>;

    /// Write a pre-constructed scroll (preserving metadata). Default
    /// implementation defers to `write` but implementations are encouraged to
    /// override for efficiency.
    fn write_scroll(&self, scroll: Scroll) -> NamespaceResult<Scroll> {
        self.write(&scroll.key, scroll.data.clone())
    }

    /// List all paths under a prefix, respecting segment boundaries.
    fn list(&self, prefix: &str) -> NamespaceResult<Vec<String>>;

    /// Subscribe to changes matching a pattern. Default implementation returns
    /// `WatchUnavailable`.
    fn watch(&self, _pattern: &WatchPattern) -> NamespaceResult<WatchReceiver> {
        Err(NineSError::WatchUnavailable(
            "namespace does not support watch()",
        ))
    }

    /// Close the namespace, releasing resources.
    fn close(&self) -> NamespaceResult<()> {
        Ok(())
    }
}
