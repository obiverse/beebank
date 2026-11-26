//! Push-based event system for FFI consumers.
//!
//! Architecture: UI → commands → beebank → events → UI
//!
//! Instead of polling, hosts register a callback function that beebank
//! invokes when scrolls change. This enables reactive UI patterns.

use std::collections::HashMap;
use std::ffi::CString;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use nine_s_core::scroll::Scroll;
use nine_s_core::watch::WatchPattern;
use parking_lot::RwLock;

/// Callback function type for scroll events.
///
/// # Safety
/// The JSON string is valid only for the duration of the callback.
/// Host must copy the data if needed beyond the callback scope.
pub type ScrollCallback =
    extern "C" fn(event_json: *const c_char, user_data: *mut std::ffi::c_void);

/// Event types pushed to the host.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A scroll was written or updated.
    ScrollChanged { scroll: Scroll },
    /// A scroll was deleted.
    ScrollDeleted { path: String },
    /// Subscription was established.
    Subscribed {
        subscription_id: u64,
        pattern: String,
    },
    /// Subscription was cancelled.
    Unsubscribed { subscription_id: u64 },
    /// An error occurred.
    Error { code: String, message: String },
}

/// A registered subscription.
struct Subscription {
    id: u64,
    pattern: WatchPattern,
    callback: ScrollCallback,
    user_data: *mut std::ffi::c_void,
}

// Safety: user_data is owned by the host and only passed back during callbacks
unsafe impl Send for Subscription {}
unsafe impl Sync for Subscription {}

/// Global event dispatcher for FFI.
#[derive(Default)]
pub struct EventDispatcher {
    subscriptions: RwLock<HashMap<u64, Subscription>>,
    next_id: AtomicU64,
}

impl EventDispatcher {
    pub fn new() -> Self {
        Self {
            subscriptions: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// Subscribes to scroll changes matching a pattern.
    ///
    /// Returns a subscription ID for later cancellation.
    pub fn subscribe(
        &self,
        pattern: WatchPattern,
        callback: ScrollCallback,
        user_data: *mut std::ffi::c_void,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let pattern_str = pattern.as_str().to_string();

        self.subscriptions.write().insert(
            id,
            Subscription {
                id,
                pattern,
                callback,
                user_data,
            },
        );

        // Notify host of successful subscription
        self.dispatch_to(
            id,
            callback,
            user_data,
            &Event::Subscribed {
                subscription_id: id,
                pattern: pattern_str,
            },
        );

        id
    }

    /// Unsubscribes from scroll changes.
    pub fn unsubscribe(&self, subscription_id: u64) -> bool {
        if let Some(sub) = self.subscriptions.write().remove(&subscription_id) {
            self.dispatch_to(
                sub.id,
                sub.callback,
                sub.user_data,
                &Event::Unsubscribed {
                    subscription_id: sub.id,
                },
            );
            true
        } else {
            false
        }
    }

    /// Dispatches a scroll change event to all matching subscribers.
    pub fn dispatch_scroll_changed(&self, scroll: &Scroll) {
        let subs = self.subscriptions.read();
        for sub in subs.values() {
            if sub.pattern.matches(&scroll.key) {
                self.dispatch_to(
                    sub.id,
                    sub.callback,
                    sub.user_data,
                    &Event::ScrollChanged {
                        scroll: scroll.clone(),
                    },
                );
            }
        }
    }

    /// Dispatches a scroll deletion event to all matching subscribers.
    pub fn dispatch_scroll_deleted(&self, path: &str) {
        let subs = self.subscriptions.read();
        for sub in subs.values() {
            if sub.pattern.matches(path) {
                self.dispatch_to(
                    sub.id,
                    sub.callback,
                    sub.user_data,
                    &Event::ScrollDeleted {
                        path: path.to_string(),
                    },
                );
            }
        }
    }

    /// Dispatches an error event to a specific subscriber.
    pub fn dispatch_error(&self, subscription_id: u64, code: &str, message: &str) {
        let subs = self.subscriptions.read();
        if let Some(sub) = subs.get(&subscription_id) {
            self.dispatch_to(
                sub.id,
                sub.callback,
                sub.user_data,
                &Event::Error {
                    code: code.to_string(),
                    message: message.to_string(),
                },
            );
        }
    }

    /// Internal: serialize event and invoke callback.
    fn dispatch_to(
        &self,
        _id: u64,
        callback: ScrollCallback,
        user_data: *mut std::ffi::c_void,
        event: &Event,
    ) {
        if let Ok(json) = serde_json::to_string(event) {
            if let Ok(cstring) = CString::new(json) {
                callback(cstring.as_ptr(), user_data);
            }
        }
    }

    /// Returns the number of active subscriptions.
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.read().len()
    }

    /// Clears all subscriptions (used on shutdown).
    pub fn clear(&self) {
        self.subscriptions.write().clear();
    }
}

/// Global dispatcher instance.
static DISPATCHER: once_cell::sync::Lazy<Arc<EventDispatcher>> =
    once_cell::sync::Lazy::new(|| Arc::new(EventDispatcher::new()));

/// Returns the global event dispatcher.
pub fn dispatcher() -> &'static EventDispatcher {
    &DISPATCHER
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::ffi::CStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Test-local state stored in user_data to avoid cross-test interference
    struct TestState {
        callback_count: AtomicUsize,
        last_event_type: parking_lot::Mutex<Option<String>>,
    }

    impl TestState {
        fn new() -> Box<Self> {
            Box::new(Self {
                callback_count: AtomicUsize::new(0),
                last_event_type: parking_lot::Mutex::new(None),
            })
        }
    }

    extern "C" fn test_callback(event_json: *const c_char, user_data: *mut std::ffi::c_void) {
        if user_data.is_null() {
            return;
        }
        let state = unsafe { &*(user_data as *const TestState) };
        state.callback_count.fetch_add(1, Ordering::SeqCst);
        if !event_json.is_null() {
            let cstr = unsafe { CStr::from_ptr(event_json) };
            if let Ok(s) = cstr.to_str() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
                    *state.last_event_type.lock() =
                        v.get("type").and_then(|t| t.as_str()).map(String::from);
                }
            }
        }
    }

    #[test]
    fn subscribe_and_dispatch() {
        let state = TestState::new();
        let state_ptr = Box::into_raw(state) as *mut std::ffi::c_void;

        let dispatcher = EventDispatcher::new();
        let pattern = WatchPattern::parse("/vault/**").unwrap();
        let id = dispatcher.subscribe(pattern, test_callback, state_ptr);

        let state = unsafe { &*(state_ptr as *const TestState) };

        // Should have received "subscribed" event
        assert_eq!(state.callback_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            *state.last_event_type.lock(),
            Some("subscribed".to_string())
        );

        // Dispatch a scroll change
        let scroll = Scroll::new("/vault/profile", json!({"name": "test"}));
        dispatcher.dispatch_scroll_changed(&scroll);

        assert_eq!(state.callback_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            *state.last_event_type.lock(),
            Some("scroll_changed".to_string())
        );

        // Unsubscribe
        assert!(dispatcher.unsubscribe(id));
        assert_eq!(state.callback_count.load(Ordering::SeqCst), 3);
        assert_eq!(
            *state.last_event_type.lock(),
            Some("unsubscribed".to_string())
        );

        // Cleanup
        unsafe {
            let _ = Box::from_raw(state_ptr as *mut TestState);
        }
    }

    #[test]
    fn pattern_filtering() {
        let state = TestState::new();
        let state_ptr = Box::into_raw(state) as *mut std::ffi::c_void;

        let dispatcher = EventDispatcher::new();
        let pattern = WatchPattern::parse("/vault/*").unwrap();
        dispatcher.subscribe(pattern, test_callback, state_ptr);

        let state = unsafe { &*(state_ptr as *const TestState) };

        // Get count after subscribe (which triggers "subscribed" event)
        assert_eq!(state.callback_count.load(Ordering::SeqCst), 1);

        // This should match /vault/*
        let scroll1 = Scroll::new("/vault/profile", json!({}));
        dispatcher.dispatch_scroll_changed(&scroll1);
        assert_eq!(state.callback_count.load(Ordering::SeqCst), 2);

        // This should NOT match /vault/* (nested path)
        let scroll2 = Scroll::new("/vault/tx/123", json!({}));
        dispatcher.dispatch_scroll_changed(&scroll2);
        assert_eq!(state.callback_count.load(Ordering::SeqCst), 2); // No change

        // Cleanup
        unsafe {
            let _ = Box::from_raw(state_ptr as *mut TestState);
        }
    }
}
