//! Shared error types for the 9S core crates.

use thiserror::Error;

/// Result type used throughout all 9S crates.
pub type NineSResult<T> = Result<T, NineSError>;

/// Rich error enum capturing the most common failure scenarios when working with
/// 9S namespaces, scrolls, and kernels.
#[derive(Debug, Error)]
pub enum NineSError {
    /// Provided path violates protocol constraints (must start with `/`,
    /// contain only valid characters, etc.).
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    /// Returned when a namespace has been closed and can no longer be used.
    #[error("namespace closed")]
    Closed,

    /// Watch streams are unavailable (e.g., when compiled without channels).
    #[error("watch operation unavailable: {0}")]
    WatchUnavailable(&'static str),

    /// Underlying IO failure (native only).
    #[cfg(not(target_arch = "wasm32"))]
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Serde serialization/deserialization failure.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Catch-all for remaining errors.
    #[error("{0}")]
    Other(String),
}

impl From<&str> for NineSError {
    fn from(value: &str) -> Self {
        Self::Other(value.to_owned())
    }
}

impl From<String> for NineSError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}

impl NineSError {
    /// Helper to construct an `InvalidPath` error.
    pub fn invalid_path(path: impl Into<String>, reason: impl Into<String>) -> Self {
        NineSError::InvalidPath {
            path: path.into(),
            reason: reason.into(),
        }
    }
}
