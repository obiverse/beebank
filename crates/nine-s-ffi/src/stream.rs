//! Stream-based API for flutter_rust_bridge integration.
//!
//! This module provides `StreamSink`-compatible streaming APIs that map
//! directly to Dart's `Stream` type when used with flutter_rust_bridge.
//!
//! # Usage with flutter_rust_bridge
//!
//! In Rust:
//! ```ignore
//! pub fn watch_scrolls(sink: StreamSink<ScrollEvent>, pattern: String) -> Result<()> {
//!     stream::watch_scrolls_stream(sink, &pattern)
//! }
//! ```
//!
//! In Dart:
//! ```dart
//! final stream = api.watchScrolls(pattern: "/vault/**");
//! stream.listen((event) {
//!   print("Scroll changed: ${event.scroll.key}");
//! });
//! ```

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use nine_s_core::scroll::Scroll;
use nine_s_core::watch::WatchPattern;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// Event types emitted to the stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScrollEvent {
    /// A scroll was written or updated.
    Changed { scroll: Scroll },
    /// A scroll was deleted.
    Deleted { path: String },
    /// Stream started successfully.
    Started { pattern: String },
    /// An error occurred.
    Error { code: String, message: String },
}

/// Trait for stream sinks - compatible with flutter_rust_bridge's StreamSink.
///
/// Implementations should send data to the Dart side.
pub trait StreamSink<T>: Send + Sync {
    /// Adds an item to the stream.
    fn add(&self, value: T);

    /// Closes the stream.
    fn close(&self);
}

/// A stream subscription handle.
#[derive(Debug)]
pub struct StreamHandle {
    id: u64,
    active: Arc<AtomicBool>,
}

impl StreamHandle {
    /// Cancels the stream subscription.
    pub fn cancel(&self) {
        self.active.store(false, Ordering::SeqCst);
    }

    /// Returns whether the stream is still active.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
}

/// Global stream registry.
struct StreamRegistry {
    streams: RwLock<Vec<StreamSubscription>>,
    next_id: std::sync::atomic::AtomicU64,
}

struct StreamSubscription {
    id: u64,
    pattern: WatchPattern,
    sink: Box<dyn Fn(ScrollEvent) + Send + Sync>,
    active: Arc<AtomicBool>,
}

impl StreamRegistry {
    fn new() -> Self {
        Self {
            streams: RwLock::new(Vec::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn subscribe<F>(&self, pattern: WatchPattern, callback: F) -> StreamHandle
    where
        F: Fn(ScrollEvent) + Send + Sync + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let active = Arc::new(AtomicBool::new(true));
        let pattern_str = pattern.as_str().to_string();

        self.streams.write().push(StreamSubscription {
            id,
            pattern,
            sink: Box::new(callback),
            active: active.clone(),
        });

        // Emit started event
        if let Some(sub) = self.streams.read().iter().find(|s| s.id == id) {
            (sub.sink)(ScrollEvent::Started {
                pattern: pattern_str,
            });
        }

        StreamHandle { id, active }
    }

    fn unsubscribe(&self, id: u64) {
        self.streams.write().retain(|s| s.id != id);
    }

    fn dispatch(&self, scroll: &Scroll) {
        let streams = self.streams.read();
        for sub in streams.iter() {
            if sub.active.load(Ordering::SeqCst) && sub.pattern.matches(&scroll.key) {
                (sub.sink)(ScrollEvent::Changed {
                    scroll: scroll.clone(),
                });
            }
        }
    }

    fn dispatch_deleted(&self, path: &str) {
        let streams = self.streams.read();
        for sub in streams.iter() {
            if sub.active.load(Ordering::SeqCst) && sub.pattern.matches(path) {
                (sub.sink)(ScrollEvent::Deleted {
                    path: path.to_string(),
                });
            }
        }
    }

    fn cleanup_inactive(&self) {
        self.streams
            .write()
            .retain(|s| s.active.load(Ordering::SeqCst));
    }
}

static REGISTRY: once_cell::sync::Lazy<StreamRegistry> =
    once_cell::sync::Lazy::new(StreamRegistry::new);

/// Subscribes to scroll changes matching a pattern.
///
/// Returns a handle that can be used to cancel the subscription.
///
/// # Arguments
/// * `pattern` - Glob pattern (e.g., "/vault/**")
/// * `callback` - Function called with each scroll event
pub fn subscribe<F>(pattern: &str, callback: F) -> Result<StreamHandle, String>
where
    F: Fn(ScrollEvent) + Send + Sync + 'static,
{
    let pattern = WatchPattern::parse(pattern).map_err(|e| e.to_string())?;
    Ok(REGISTRY.subscribe(pattern, callback))
}

/// Cancels a stream subscription.
pub fn unsubscribe(handle: &StreamHandle) {
    handle.cancel();
    REGISTRY.unsubscribe(handle.id);
}

/// Dispatches a scroll change to all matching stream subscribers.
///
/// Call this after writing a scroll to notify all watchers.
pub fn dispatch_changed(scroll: &Scroll) {
    REGISTRY.dispatch(scroll);
}

/// Dispatches a scroll deletion to all matching stream subscribers.
pub fn dispatch_deleted(path: &str) {
    REGISTRY.dispatch_deleted(path);
}

/// Cleans up inactive stream subscriptions.
///
/// Call periodically to remove cancelled subscriptions.
pub fn cleanup() {
    REGISTRY.cleanup_inactive();
}

// =============================================================================
// flutter_rust_bridge compatible API
// =============================================================================

/// Watches scrolls matching a pattern, streaming events to the sink.
///
/// This is the primary API for flutter_rust_bridge integration.
/// In flutter_rust_bridge, define this as:
///
/// ```ignore
/// #[flutter_rust_bridge::frb]
/// pub fn watch_scrolls(sink: StreamSink<ScrollEvent>, pattern: String) -> Result<StreamHandle> {
///     stream::watch_with_sink(sink, &pattern)
/// }
/// ```
///
/// On the Dart side:
/// ```dart
/// final stream = api.watchScrolls(pattern: "/vault/**");
/// await for (final event in stream) {
///   // handle event
/// }
/// ```
pub fn watch_with_sink<S>(sink: S, pattern: &str) -> Result<StreamHandle, String>
where
    S: StreamSink<ScrollEvent> + 'static,
{
    let sink = Arc::new(sink);
    subscribe(pattern, move |event| {
        sink.add(event);
    })
}

/// Simple channel-based sink for testing and non-flutter_rust_bridge use.
pub struct ChannelSink<T> {
    tx: std::sync::mpsc::Sender<T>,
    closed: AtomicBool,
}

impl<T: Clone + Send + 'static> ChannelSink<T> {
    /// Creates a new channel sink and receiver.
    pub fn new() -> (Self, std::sync::mpsc::Receiver<T>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (
            Self {
                tx,
                closed: AtomicBool::new(false),
            },
            rx,
        )
    }
}

impl<T: Clone + Send + 'static> StreamSink<T> for ChannelSink<T> {
    fn add(&self, value: T) {
        if !self.closed.load(Ordering::SeqCst) {
            let _ = self.tx.send(value);
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn stream_subscription_roundtrip() {
        // Use local registry to avoid test interference
        let registry = StreamRegistry::new();
        let (sink, rx) = ChannelSink::<ScrollEvent>::new();
        let sink = Arc::new(sink);

        let pattern = WatchPattern::parse("/vault/**").unwrap();
        let handle = registry.subscribe(pattern, move |event| {
            sink.add(event);
        });

        // Should receive "started" event
        let event = rx.recv_timeout(Duration::from_millis(100)).unwrap();
        assert!(matches!(event, ScrollEvent::Started { .. }));

        // Dispatch a scroll change
        let scroll = Scroll::new("/vault/profile", json!({"name": "test"}));
        registry.dispatch(&scroll);

        let event = rx.recv_timeout(Duration::from_millis(100)).unwrap();
        match event {
            ScrollEvent::Changed { scroll: s } => {
                assert_eq!(s.key, "/vault/profile");
            }
            _ => panic!("expected Changed event"),
        }

        // Cancel subscription
        handle.cancel();
        registry.unsubscribe(handle.id);
        assert!(!handle.is_active());
    }

    #[test]
    fn stream_pattern_filtering() {
        // Use local registry to avoid test interference
        let registry = StreamRegistry::new();
        let (sink, rx) = ChannelSink::<ScrollEvent>::new();
        let sink = Arc::new(sink);

        let pattern = WatchPattern::parse("/vault/*").unwrap();
        let _handle = registry.subscribe(pattern, move |event| {
            sink.add(event);
        });

        // Consume the "started" event
        let _ = rx.recv_timeout(Duration::from_millis(100));

        // Should match /vault/*
        let scroll1 = Scroll::new("/vault/profile", json!({}));
        registry.dispatch(&scroll1);
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_ok());

        // Should NOT match /vault/* (too deep)
        let scroll2 = Scroll::new("/vault/tx/123", json!({}));
        registry.dispatch(&scroll2);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    }
}
