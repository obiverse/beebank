//! FFI bindings for host applications.
//!
//! # Event System
//!
//! The FFI provides a push-based event system for reactive UI patterns:
//!
//! ```text
//! UI → commands → beebank → events → UI
//! ```
//!
//! Instead of polling, hosts register callbacks via `nine_s_subscribe`.
//! Beebank invokes these callbacks when scrolls change.

pub mod events;
pub mod stream;

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::sync::{Mutex, RwLock};

use nine_s_core::errors::NineSError;
use nine_s_core::namespace::Namespace;
use nine_s_core::watch::WatchPattern;
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use serde_json::Value;

pub use events::{Event, ScrollCallback};

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
    static LAST_ERROR_CODE: RefCell<NineSErrorCode> = const { RefCell::new(NineSErrorCode::Ok) };
}

#[repr(C)]
pub struct StoreHandle {
    _private: [u8; 0],
}

struct StoreHandleInner {
    store: Store,
}

#[repr(C)]
pub struct KernelHandle {
    _private: [u8; 0],
}

struct KernelHandleInner {
    kernel: RwLock<Kernel>,
}

#[repr(C)]
pub struct WatchHandle {
    _private: [u8; 0],
}

struct WatchHandleInner {
    receiver: Mutex<nine_s_core::watch::WatchReceiver>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NineSErrorCode {
    Ok = 0,
    InvalidArgument = 1,
    NotFound = 2,
    Closed = 3,
    WatchUnavailable = 4,
    Io = 5,
    Serde = 6,
    Disconnected = 7,
    Unknown = 100,
}

/// Returns the semantic version of the FFI surface.
#[no_mangle]
pub extern "C" fn nine_s_version() -> u32 {
    1
}

/// Sets the NINE_S_ROOT environment variable for store path resolution.
///
/// Call this before opening any stores on platforms where $HOME is not writable
/// (e.g., iOS sandbox). The path should be the app's documents directory.
///
/// # Safety
/// - `path` must be a valid null-terminated C string.
///
/// # Returns
/// 1 on success, 0 on failure.
#[no_mangle]
pub unsafe extern "C" fn nine_s_set_root(path: *const c_char) -> i32 {
    clear_last_error();
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => {
            set_last_error(message, NineSErrorCode::InvalidArgument);
            return 0;
        }
    };
    std::env::set_var("NINE_S_ROOT", path);
    1
}

/// Returns the last error message for the current thread (caller frees).
#[no_mangle]
pub extern "C" fn nine_s_last_error_message() -> *mut c_char {
    let message = LAST_ERROR.with(|cell| cell.borrow_mut().take());
    match message {
        Some(message) => CString::new(message)
            .map(|s| s.into_raw())
            .unwrap_or(ptr::null_mut()),
        None => ptr::null_mut(),
    }
}

/// Returns the last error code for the current thread.
#[no_mangle]
pub extern "C" fn nine_s_last_error_code() -> NineSErrorCode {
    LAST_ERROR_CODE.with(|cell| *cell.borrow())
}

/// Frees a string returned from the FFI.
///
/// # Safety
/// The pointer must have been returned from this FFI and not already freed.
#[no_mangle]
pub unsafe extern "C" fn nine_s_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = CString::from_raw(ptr);
}

/// Opens a store handle (caller owns the returned pointer).
///
/// # Safety
/// - `app` must be a valid null-terminated C string.
/// - If `master_key_len > 0`, `master_key` must point to a valid buffer of that length.
#[no_mangle]
pub unsafe extern "C" fn nine_s_store_open(
    app: *const c_char,
    master_key: *const u8,
    master_key_len: usize,
) -> *mut StoreHandle {
    clear_last_error();
    let app = match read_cstr(app, "app") {
        Ok(value) => value,
        Err(message) => {
            return set_last_error_and_null_handle(message, NineSErrorCode::InvalidArgument)
        }
    };

    let master_key = if master_key_len == 0 {
        &[]
    } else {
        if master_key.is_null() {
            return set_last_error_and_null_handle(
                "master_key is null but len > 0".into(),
                NineSErrorCode::InvalidArgument,
            );
        }
        std::slice::from_raw_parts(master_key, master_key_len)
    };

    match Store::open(&app, master_key) {
        Ok(store) => Box::into_raw(Box::new(StoreHandleInner { store })) as *mut StoreHandle,
        Err(err) => set_last_error_and_null_handle(err.to_string(), code_from_error(&err)),
    }
}

/// Opens a store with per-app HKDF salt (recommended for new stores).
///
/// # Safety
/// - `app` must be a valid null-terminated C string.
/// - If `master_key_len > 0`, `master_key` must point to a valid buffer of that length.
/// - If `salt_len > 0`, `salt` must point to a valid buffer of that length.
#[no_mangle]
pub unsafe extern "C" fn nine_s_store_open_with_salt(
    app: *const c_char,
    master_key: *const u8,
    master_key_len: usize,
    salt: *const u8,
    salt_len: usize,
) -> *mut StoreHandle {
    clear_last_error();
    let app = match read_cstr(app, "app") {
        Ok(value) => value,
        Err(message) => {
            return set_last_error_and_null_handle(message, NineSErrorCode::InvalidArgument)
        }
    };

    let master_key = if master_key_len == 0 {
        &[]
    } else {
        if master_key.is_null() {
            return set_last_error_and_null_handle(
                "master_key is null but len > 0".into(),
                NineSErrorCode::InvalidArgument,
            );
        }
        std::slice::from_raw_parts(master_key, master_key_len)
    };

    let salt = if salt_len == 0 {
        &[]
    } else {
        if salt.is_null() {
            return set_last_error_and_null_handle(
                "salt is null but len > 0".into(),
                NineSErrorCode::InvalidArgument,
            );
        }
        std::slice::from_raw_parts(salt, salt_len)
    };

    #[cfg(feature = "wallet")]
    {
        match Store::open_with_salt(&app, master_key, salt) {
            Ok(store) => Box::into_raw(Box::new(StoreHandleInner { store })) as *mut StoreHandle,
            Err(err) => set_last_error_and_null_handle(err.to_string(), code_from_error(&err)),
        }
    }
    #[cfg(not(feature = "wallet"))]
    {
        let _ = (master_key, salt);
        set_last_error_and_null_handle(
            "wallet feature disabled; open_with_salt unavailable".into(),
            NineSErrorCode::Unknown,
        )
    }
}

/// Generates a random 32-byte salt for HKDF.
///
/// # Arguments
/// * `out` - Buffer to write 32 bytes into (must be at least 32 bytes)
///
/// # Returns
/// 1 on success, 0 on error.
///
/// # Safety
/// `out` must point to a buffer of at least 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn nine_s_generate_salt(out: *mut u8) -> i32 {
    clear_last_error();
    if out.is_null() {
        set_last_error("out buffer is null".into(), NineSErrorCode::InvalidArgument);
        return 0;
    }
    #[cfg(feature = "wallet")]
    {
        let salt = nine_s_store::crypto::generate_salt();
        std::ptr::copy_nonoverlapping(salt.as_ptr(), out, 32);
        1
    }
    #[cfg(not(feature = "wallet"))]
    {
        set_last_error(
            "wallet feature disabled; generate_salt unavailable".into(),
            NineSErrorCode::Unknown,
        );
        0
    }
}

/// Closes a store handle.
#[no_mangle]
pub extern "C" fn nine_s_store_close(handle: *mut StoreHandle) {
    clear_last_error();
    if handle.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(handle as *mut StoreHandleInner);
    }
}

/// Writes JSON data to a path and returns the stored scroll JSON (caller frees).
#[no_mangle]
pub extern "C" fn nine_s_store_write(
    handle: *mut StoreHandle,
    path: *const c_char,
    json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let store = match handle_ref(handle) {
        Ok(store) => store,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let json = match read_cstr(json, "json") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let value: Value = match serde_json::from_str(&json) {
        Ok(value) => value,
        Err(err) => return set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
    };

    match store.write(&path, value) {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Reads a scroll by path and returns its JSON payload (caller frees).
#[no_mangle]
pub extern "C" fn nine_s_store_read(handle: *mut StoreHandle, path: *const c_char) -> *mut c_char {
    clear_last_error();
    let store = match handle_ref(handle) {
        Ok(store) => store,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };

    match store.read(&path) {
        Ok(Some(scroll)) => json_to_cstring(&scroll),
        Ok(None) => ptr::null_mut(),
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Lists keys under a prefix and returns a JSON array of strings.
#[no_mangle]
pub extern "C" fn nine_s_store_list(
    handle: *mut StoreHandle,
    prefix: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let store = match handle_ref(handle) {
        Ok(store) => store,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let prefix = match read_cstr(prefix, "prefix") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };

    match store.list(&prefix) {
        Ok(paths) => match serde_json::to_string(&paths) {
            Ok(value) => to_cstring(value),
            Err(err) => set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
        },
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Creates an anchor and returns the anchor id (caller frees).
#[no_mangle]
pub extern "C" fn nine_s_store_anchor(handle: *mut StoreHandle) -> *mut c_char {
    clear_last_error();
    let store = match handle_ref(handle) {
        Ok(store) => store,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match store.anchor() {
        Ok(anchor) => to_cstring(anchor.id),
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Restores a store to the anchor id. Returns 1 on success, 0 on error.
#[no_mangle]
pub extern "C" fn nine_s_store_restore(handle: *mut StoreHandle, anchor_id: *const c_char) -> i32 {
    clear_last_error();
    let store = match handle_ref(handle) {
        Ok(store) => store,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::InvalidArgument),
    };
    let anchor_id = match read_cstr(anchor_id, "anchor_id") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::InvalidArgument),
    };
    match store.restore(&anchor_id) {
        Ok(()) => 1,
        Err(err) => set_last_error_and_zero(err.to_string(), code_from_error(&err)),
    }
}

/// Creates a new kernel handle.
#[no_mangle]
pub extern "C" fn nine_s_kernel_new() -> *mut KernelHandle {
    clear_last_error();
    let kernel = Kernel::new();
    Box::into_raw(Box::new(KernelHandleInner {
        kernel: RwLock::new(kernel),
    })) as *mut KernelHandle
}

/// Closes a kernel handle.
#[no_mangle]
pub extern "C" fn nine_s_kernel_close(handle: *mut KernelHandle) {
    clear_last_error();
    if handle.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(handle as *mut KernelHandleInner);
    }
}

/// Mounts a store handle into the kernel at a prefix.
#[no_mangle]
pub extern "C" fn nine_s_kernel_mount_store(
    handle: *mut KernelHandle,
    prefix: *const c_char,
    store_handle: *mut StoreHandle,
    priority: i32,
) -> i32 {
    clear_last_error();
    let prefix = match read_cstr(prefix, "prefix") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::InvalidArgument),
    };
    let store = match handle_ref(store_handle) {
        Ok(store) => store.clone(),
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::InvalidArgument),
    };
    let mut kernel = match kernel_write_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::Unknown),
    };
    match kernel.mount_with_priority(prefix, Box::new(store), priority) {
        Ok(()) => 1,
        Err(err) => set_last_error_and_zero(err.to_string(), code_from_error(&err)),
    }
}

/// Unmounts the namespace at a prefix. Returns 1 on success.
#[no_mangle]
pub extern "C" fn nine_s_kernel_unmount(handle: *mut KernelHandle, prefix: *const c_char) -> i32 {
    clear_last_error();
    let prefix = match read_cstr(prefix, "prefix") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::InvalidArgument),
    };
    let mut kernel = match kernel_write_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_zero(message, NineSErrorCode::Unknown),
    };
    match kernel.unmount(&prefix) {
        Ok(_) => 1,
        Err(err) => set_last_error_and_zero(err.to_string(), code_from_error(&err)),
    }
}

/// Writes JSON data through the kernel and returns the stored scroll JSON.
#[no_mangle]
pub extern "C" fn nine_s_kernel_write(
    handle: *mut KernelHandle,
    path: *const c_char,
    json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let kernel = match kernel_read_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::Unknown),
    };
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let json = match read_cstr(json, "json") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let value: Value = match serde_json::from_str(&json) {
        Ok(value) => value,
        Err(err) => return set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
    };

    match kernel.write(&path, value) {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Reads a scroll through the kernel and returns its JSON payload.
#[no_mangle]
pub extern "C" fn nine_s_kernel_read(
    handle: *mut KernelHandle,
    path: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let kernel = match kernel_read_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::Unknown),
    };
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match kernel.read(&path) {
        Ok(Some(scroll)) => json_to_cstring(&scroll),
        Ok(None) => ptr::null_mut(),
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Lists keys under a prefix through the kernel.
#[no_mangle]
pub extern "C" fn nine_s_kernel_list(
    handle: *mut KernelHandle,
    prefix: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let kernel = match kernel_read_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::Unknown),
    };
    let prefix = match read_cstr(prefix, "prefix") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match kernel.list(&prefix) {
        Ok(paths) => match serde_json::to_string(&paths) {
            Ok(value) => to_cstring(value),
            Err(err) => set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
        },
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Subscribes to kernel watch events. Returns a watch handle.
#[no_mangle]
pub extern "C" fn nine_s_kernel_watch(
    handle: *mut KernelHandle,
    pattern: *const c_char,
) -> *mut WatchHandle {
    clear_last_error();
    let kernel = match kernel_read_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_null_watch(message, NineSErrorCode::Unknown),
    };
    let pattern = match read_cstr(pattern, "pattern") {
        Ok(value) => value,
        Err(message) => {
            return set_last_error_and_null_watch(message, NineSErrorCode::InvalidArgument)
        }
    };
    let pattern = match WatchPattern::parse(&pattern) {
        Ok(value) => value,
        Err(err) => return set_last_error_and_null_watch(err.to_string(), code_from_error(&err)),
    };
    match kernel.watch(&pattern) {
        Ok(receiver) => Box::into_raw(Box::new(WatchHandleInner {
            receiver: Mutex::new(receiver),
        })) as *mut WatchHandle,
        Err(err) => set_last_error_and_null_watch(err.to_string(), code_from_error(&err)),
    }
}

/// Receives the next watch event (blocking). Returns NULL on disconnect.
#[no_mangle]
pub extern "C" fn nine_s_watch_next(handle: *mut WatchHandle) -> *mut c_char {
    clear_last_error();
    let receiver = match watch_lock(handle) {
        Ok(receiver) => receiver,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match receiver.recv() {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(_) => ptr::null_mut(),
    }
}

/// Attempts to receive the next watch event without blocking.
#[no_mangle]
pub extern "C" fn nine_s_watch_next_try(handle: *mut WatchHandle) -> *mut c_char {
    clear_last_error();
    let receiver = match watch_lock(handle) {
        Ok(receiver) => receiver,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match receiver.try_recv() {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(std::sync::mpsc::TryRecvError::Empty) => ptr::null_mut(),
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            set_last_error_and_null("watch disconnected".into(), NineSErrorCode::Disconnected)
        }
    }
}

/// Receives the next watch event with a timeout (ms).
#[no_mangle]
pub extern "C" fn nine_s_watch_next_timeout(
    handle: *mut WatchHandle,
    timeout_ms: u64,
) -> *mut c_char {
    clear_last_error();
    let receiver = match watch_lock(handle) {
        Ok(receiver) => receiver,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    match receiver.recv_timeout(std::time::Duration::from_millis(timeout_ms)) {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(_) => ptr::null_mut(),
    }
}

/// Closes a watch handle.
#[no_mangle]
pub extern "C" fn nine_s_watch_close(handle: *mut WatchHandle) {
    clear_last_error();
    if handle.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(handle as *mut WatchHandleInner);
    }
}

// =============================================================================
// Seal/Unseal API (PNIP-0011: N-Dimensional Sealing)
// =============================================================================

/// Seals a scroll with n-dimensional protection.
///
/// # Arguments
/// * `scroll_json` - JSON string of the scroll to seal
/// * `seal_json` - JSON string of the Seal configuration
/// * `credentials_json` - JSON string of credentials (e.g., `{"password": "1234"}`)
///
/// # Returns
/// JSON string of the sealed scroll, or NULL on error.
#[no_mangle]
pub extern "C" fn nine_s_seal(
    scroll_json: *const c_char,
    seal_json: *const c_char,
    credentials_json: *const c_char,
) -> *mut c_char {
    clear_last_error();

    let scroll_str = match read_cstr(scroll_json, "scroll_json") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };
    let seal_str = match read_cstr(seal_json, "seal_json") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };
    let creds_str = match read_cstr(credentials_json, "credentials_json") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };

    let scroll: nine_s_core::scroll::Scroll = match serde_json::from_str(&scroll_str) {
        Ok(v) => v,
        Err(e) => {
            return set_last_error_and_null(format!("invalid scroll: {e}"), NineSErrorCode::Serde)
        }
    };
    let seal: nine_s_store::Seal = match serde_json::from_str(&seal_str) {
        Ok(v) => v,
        Err(e) => {
            return set_last_error_and_null(format!("invalid seal: {e}"), NineSErrorCode::Serde)
        }
    };
    let creds: CredentialsJson = match serde_json::from_str(&creds_str) {
        Ok(v) => v,
        Err(e) => {
            return set_last_error_and_null(
                format!("invalid credentials: {e}"),
                NineSErrorCode::Serde,
            )
        }
    };

    let credentials = nine_s_store::Credentials {
        password: creds.password,
    };

    match nine_s_store::seal::seal(&scroll, &seal, &credentials) {
        Ok(sealed) => json_to_cstring(&sealed),
        Err(e) => set_last_error_and_null(e.to_string(), code_from_error(&e)),
    }
}

/// Unseals a scroll by satisfying all dimensions.
///
/// # Arguments
/// * `sealed_json` - JSON string of the sealed scroll
/// * `credentials_json` - JSON string of credentials
///
/// # Returns
/// JSON string of the unsealed scroll, or NULL on error.
#[no_mangle]
pub extern "C" fn nine_s_unseal(
    sealed_json: *const c_char,
    credentials_json: *const c_char,
) -> *mut c_char {
    clear_last_error();

    let sealed_str = match read_cstr(sealed_json, "sealed_json") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };
    let creds_str = match read_cstr(credentials_json, "credentials_json") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };

    let sealed: nine_s_core::scroll::Scroll = match serde_json::from_str(&sealed_str) {
        Ok(v) => v,
        Err(e) => {
            return set_last_error_and_null(
                format!("invalid sealed scroll: {e}"),
                NineSErrorCode::Serde,
            )
        }
    };
    let creds: CredentialsJson = match serde_json::from_str(&creds_str) {
        Ok(v) => v,
        Err(e) => {
            return set_last_error_and_null(
                format!("invalid credentials: {e}"),
                NineSErrorCode::Serde,
            )
        }
    };

    let credentials = nine_s_store::Credentials {
        password: creds.password,
    };

    match nine_s_store::seal::unseal(&sealed, &credentials) {
        Ok(scroll) => json_to_cstring(&scroll),
        Err(e) => set_last_error_and_null(e.to_string(), code_from_error(&e)),
    }
}

/// Creates a seal configuration with secret (password) dimension.
///
/// # Arguments
/// * `password` - The password to protect with
///
/// # Returns
/// JSON string of the Seal configuration, or NULL on error.
#[no_mangle]
pub extern "C" fn nine_s_seal_with_secret(password: *const c_char) -> *mut c_char {
    clear_last_error();

    let password = match read_cstr(password, "password") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };

    match nine_s_store::Seal::with_secret(&password) {
        Ok(seal) => json_to_cstring(&seal),
        Err(e) => set_last_error_and_null(e.to_string(), code_from_error(&e)),
    }
}

/// Creates a PreventNow-style seal (time + secret).
///
/// # Arguments
/// * `password` - The password to protect with
/// * `expires_at` - ISO 8601 expiry timestamp
///
/// # Returns
/// JSON string of the Seal configuration, or NULL on error.
#[no_mangle]
pub extern "C" fn nine_s_seal_preventnow(
    password: *const c_char,
    expires_at: *const c_char,
) -> *mut c_char {
    clear_last_error();

    let password = match read_cstr(password, "password") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };
    let expires_at = match read_cstr(expires_at, "expires_at") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };

    match nine_s_store::Seal::preventnow_default(&password, &expires_at) {
        Ok(seal) => json_to_cstring(&seal),
        Err(e) => set_last_error_and_null(e.to_string(), code_from_error(&e)),
    }
}

/// JSON representation of credentials for FFI.
#[derive(serde::Deserialize)]
struct CredentialsJson {
    password: Option<String>,
}

fn handle_ref<'a>(handle: *mut StoreHandle) -> Result<&'a Store, String> {
    if handle.is_null() {
        return Err("null store handle".into());
    }
    let handle = unsafe { &*(handle as *mut StoreHandleInner) };
    Ok(&handle.store)
}

fn kernel_read_lock<'a>(
    handle: *mut KernelHandle,
) -> Result<std::sync::RwLockReadGuard<'a, Kernel>, String> {
    if handle.is_null() {
        return Err("null kernel handle".into());
    }
    let handle = unsafe { &*(handle as *mut KernelHandleInner) };
    handle
        .kernel
        .read()
        .map_err(|_| "kernel rwlock poisoned".to_string())
}

fn kernel_write_lock<'a>(
    handle: *mut KernelHandle,
) -> Result<std::sync::RwLockWriteGuard<'a, Kernel>, String> {
    if handle.is_null() {
        return Err("null kernel handle".into());
    }
    let handle = unsafe { &*(handle as *mut KernelHandleInner) };
    handle
        .kernel
        .write()
        .map_err(|_| "kernel rwlock poisoned".to_string())
}

fn watch_lock<'a>(
    handle: *mut WatchHandle,
) -> Result<std::sync::MutexGuard<'a, nine_s_core::watch::WatchReceiver>, String> {
    if handle.is_null() {
        return Err("null watch handle".into());
    }
    let handle = unsafe { &*(handle as *mut WatchHandleInner) };
    handle
        .receiver
        .lock()
        .map_err(|_| "watch mutex poisoned".to_string())
}

fn read_cstr(ptr: *const c_char, label: &str) -> Result<String, String> {
    if ptr.is_null() {
        return Err(format!("{label} is null"));
    }
    unsafe {
        CStr::from_ptr(ptr)
            .to_str()
            .map(|value| value.to_string())
            .map_err(|_| format!("{label} contains invalid utf-8"))
    }
}

fn json_to_cstring<T: serde::Serialize>(value: &T) -> *mut c_char {
    match serde_json::to_string(value) {
        Ok(json) => to_cstring(json),
        Err(err) => set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
    }
}

fn to_cstring(value: String) -> *mut c_char {
    CString::new(value)
        .map(|s| s.into_raw())
        .unwrap_or(ptr::null_mut())
}

fn clear_last_error() {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = None;
    });
    LAST_ERROR_CODE.with(|cell| {
        *cell.borrow_mut() = NineSErrorCode::Ok;
    });
}

fn set_last_error_and_null(message: String, code: NineSErrorCode) -> *mut c_char {
    set_last_error(message, code);
    ptr::null_mut()
}

fn set_last_error_and_null_handle(message: String, code: NineSErrorCode) -> *mut StoreHandle {
    set_last_error(message, code);
    ptr::null_mut()
}

fn set_last_error_and_null_watch(message: String, code: NineSErrorCode) -> *mut WatchHandle {
    set_last_error(message, code);
    ptr::null_mut()
}

fn set_last_error_and_zero(message: String, code: NineSErrorCode) -> i32 {
    set_last_error(message, code);
    0
}

fn set_last_error(message: String, code: NineSErrorCode) {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = Some(message);
    });
    LAST_ERROR_CODE.with(|cell| {
        *cell.borrow_mut() = code;
    });
}

fn code_from_error(err: &NineSError) -> NineSErrorCode {
    match err {
        NineSError::InvalidPath { .. } => NineSErrorCode::InvalidArgument,
        NineSError::Closed => NineSErrorCode::Closed,
        NineSError::WatchUnavailable(_) => NineSErrorCode::WatchUnavailable,
        NineSError::Io(_) => NineSErrorCode::Io,
        NineSError::Serde(_) => NineSErrorCode::Serde,
        NineSError::Other(_) => NineSErrorCode::Unknown,
    }
}

// =============================================================================
// Push-based Event System (Reactive UI Pattern)
// =============================================================================

/// Subscribes to scroll changes matching a glob pattern.
///
/// The callback will be invoked on the calling thread whenever a scroll
/// matching the pattern is written. Events are JSON-encoded:
///
/// ```json
/// {"type": "scroll_changed", "scroll": {...}}
/// {"type": "scroll_deleted", "path": "/vault/old"}
/// {"type": "subscribed", "subscription_id": 1, "pattern": "/vault/**"}
/// {"type": "unsubscribed", "subscription_id": 1}
/// {"type": "error", "code": "...", "message": "..."}
/// ```
///
/// # Arguments
/// * `pattern` - Glob pattern (e.g., "/vault/**", "/wallet/*")
/// * `callback` - Function called with (event_json, user_data)
/// * `user_data` - Opaque pointer passed to callback
///
/// # Returns
/// Subscription ID (> 0) on success, 0 on error.
///
/// # Safety
/// - `pattern` must be a valid null-terminated C string.
/// - `callback` must be a valid function pointer.
/// - `user_data` is passed through unchanged to the callback.
#[no_mangle]
pub extern "C" fn nine_s_subscribe(
    pattern: *const c_char,
    callback: events::ScrollCallback,
    user_data: *mut std::ffi::c_void,
) -> u64 {
    clear_last_error();

    let pattern_str = match read_cstr(pattern, "pattern") {
        Ok(v) => v,
        Err(msg) => {
            set_last_error(msg, NineSErrorCode::InvalidArgument);
            return 0;
        }
    };

    let pattern = match WatchPattern::parse(&pattern_str) {
        Ok(p) => p,
        Err(e) => {
            set_last_error(e.to_string(), code_from_error(&e));
            return 0;
        }
    };

    events::dispatcher().subscribe(pattern, callback, user_data)
}

/// Unsubscribes from scroll changes.
///
/// # Arguments
/// * `subscription_id` - ID returned from `nine_s_subscribe`
///
/// # Returns
/// 1 if successfully unsubscribed, 0 if subscription not found.
#[no_mangle]
pub extern "C" fn nine_s_unsubscribe(subscription_id: u64) -> i32 {
    clear_last_error();
    if events::dispatcher().unsubscribe(subscription_id) {
        1
    } else {
        0
    }
}

/// Returns the number of active subscriptions.
#[no_mangle]
pub extern "C" fn nine_s_subscription_count() -> u64 {
    events::dispatcher().subscription_count() as u64
}

/// Dispatches a scroll change event to all matching subscribers.
///
/// Call this after a successful write operation to notify subscribers.
/// This is typically called internally by kernel write operations.
///
/// # Arguments
/// * `scroll_json` - JSON string of the scroll that changed
///
/// # Returns
/// 1 on success, 0 on error.
#[no_mangle]
pub extern "C" fn nine_s_dispatch_scroll_changed(scroll_json: *const c_char) -> i32 {
    clear_last_error();

    let scroll_str = match read_cstr(scroll_json, "scroll_json") {
        Ok(v) => v,
        Err(msg) => {
            set_last_error(msg, NineSErrorCode::InvalidArgument);
            return 0;
        }
    };

    let scroll: nine_s_core::scroll::Scroll = match serde_json::from_str(&scroll_str) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(format!("invalid scroll: {e}"), NineSErrorCode::Serde);
            return 0;
        }
    };

    events::dispatcher().dispatch_scroll_changed(&scroll);
    1
}

/// Kernel write with automatic event dispatch.
///
/// This is the preferred write function for reactive UIs. It:
/// 1. Writes the scroll to the kernel
/// 2. Automatically dispatches the change to all subscribers
///
/// # Arguments
/// * `handle` - Kernel handle
/// * `path` - Scroll path
/// * `json` - JSON data to write
///
/// # Returns
/// JSON string of the written scroll, or NULL on error.
#[no_mangle]
pub extern "C" fn nine_s_kernel_write_notify(
    handle: *mut KernelHandle,
    path: *const c_char,
    json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let kernel = match kernel_read_lock(handle) {
        Ok(kernel) => kernel,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::Unknown),
    };
    let path = match read_cstr(path, "path") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let json = match read_cstr(json, "json") {
        Ok(value) => value,
        Err(message) => return set_last_error_and_null(message, NineSErrorCode::InvalidArgument),
    };
    let value: Value = match serde_json::from_str(&json) {
        Ok(value) => value,
        Err(err) => return set_last_error_and_null(err.to_string(), NineSErrorCode::Serde),
    };

    match kernel.write(&path, value) {
        Ok(scroll) => {
            // Dispatch to subscribers
            events::dispatcher().dispatch_scroll_changed(&scroll);
            json_to_cstring(&scroll)
        }
        Err(err) => set_last_error_and_null(err.to_string(), code_from_error(&err)),
    }
}

/// Clears all event subscriptions.
///
/// Call this on application shutdown or when resetting state.
#[no_mangle]
pub extern "C" fn nine_s_clear_subscriptions() {
    events::dispatcher().clear();
}

// =============================================================================
// Keychain API (PNIP-0010: Keys Never Leave Secure Enclave)
// =============================================================================

#[cfg(feature = "wallet")]
mod keychain_ffi {
    use super::*;
    use nine_s_store::keychain::{KeyPath, Keychain};
    use once_cell::sync::Lazy;

    // ==========================================================================
    // Platform-specific keychain type selection (OCaml functor pattern in action)
    //
    // iOS/macOS: Use Apple Keychain Services (Secure Enclave, iCloud sync)
    // Android: Use Android Keystore (StrongBox/TEE, Google Backup)
    // Other platforms: Use file-based PersistentKeychain (dev/test)
    // ==========================================================================

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    use nine_s_store::keychain::{AppleKeychain as PlatformKeychain, AppleKeychainStorage};

    #[cfg(target_os = "android")]
    use nine_s_store::keychain::{AndroidKeychain as PlatformKeychain, AndroidKeystoreStorage};

    #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
    use nine_s_store::keychain::PersistentKeychain as PlatformKeychain;

    // ==========================================================================
    // Android JVM Storage
    //
    // Android requires a JVM reference to make JNI calls. This is obtained from
    // JNI_OnLoad when the native library is loaded by the Android runtime.
    // ==========================================================================

    #[cfg(target_os = "android")]
    static ANDROID_JVM: once_cell::sync::OnceCell<jni::JavaVM> = once_cell::sync::OnceCell::new();

    /// Called by Android when the native library is loaded.
    /// Stores the JVM reference for later use by AndroidKeystoreStorage.
    #[cfg(target_os = "android")]
    #[no_mangle]
    pub extern "system" fn JNI_OnLoad(
        vm: jni::JavaVM,
        _reserved: *mut std::ffi::c_void,
    ) -> jni::sys::jint {
        // Store the JVM for use by the keychain
        let _ = ANDROID_JVM.set(vm);
        jni::sys::JNI_VERSION_1_6
    }

    /// Global keychain instance.
    ///
    /// Platform detection:
    /// - iOS/macOS: AppleKeychain (Keychain Services, iCloud sync capable)
    /// - Android: AndroidKeychain (Keystore, Google Backup capable)
    /// - Other: PersistentKeychain (file-based, development/testing)
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    static KEYCHAIN: Lazy<Mutex<PlatformKeychain>> = Lazy::new(|| {
        // Run migration from FileStorage to AppleKeychain on first access.
        // This ensures existing users' seeds are migrated to iCloud Keychain.
        if let Err(e) = nine_s_store::migrate_to_apple_keychain() {
            eprintln!("[beebank] keychain migration failed: {e}");
        }

        let storage = AppleKeychainStorage::preventnow();
        Mutex::new(PlatformKeychain::with_storage(storage))
    });

    #[cfg(target_os = "android")]
    static KEYCHAIN: Lazy<Mutex<PlatformKeychain>> = Lazy::new(|| {
        let jvm = ANDROID_JVM
            .get()
            .expect("JNI_OnLoad must be called before using keychain")
            .clone();
        let storage = AndroidKeystoreStorage::preventnow(jvm);
        Mutex::new(PlatformKeychain::with_storage(storage))
    });

    #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "android")))]
    static KEYCHAIN: Lazy<Mutex<PlatformKeychain>> = Lazy::new(|| {
        Mutex::new(PlatformKeychain::new().expect("failed to create persistent keychain"))
    });

    /// Generate a new sovereign seed in the keychain.
    ///
    /// Returns the seed ID as a 64-character hex string (caller frees),
    /// or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_generate_seed() -> *mut c_char {
        clear_last_error();

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.generate_seed() {
            Ok(seed_id) => to_cstring(hex::encode(seed_id.as_bytes())),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Import a seed from BIP39 mnemonic.
    ///
    /// Returns the seed ID as a 64-character hex string (caller frees),
    /// or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_import_seed(mnemonic: *const c_char) -> *mut c_char {
        clear_last_error();

        let mnemonic = match read_cstr(mnemonic, "mnemonic") {
            Ok(v) => v,
            Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.import_seed(&mnemonic) {
            Ok(seed_id) => to_cstring(hex::encode(seed_id.as_bytes())),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Check if a seed exists in the keychain.
    ///
    /// Returns 1 if seed exists, 0 if not, -1 on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_has_seed() -> i32 {
        clear_last_error();

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                set_last_error("keychain lock poisoned".into(), NineSErrorCode::Unknown);
                return -1;
            }
        };

        match keychain.has_seed() {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => {
                set_last_error(e.to_string(), NineSErrorCode::Unknown);
                -1
            }
        }
    }

    /// Export the BIP39 mnemonic (24 recovery words).
    ///
    /// Returns the mnemonic string (caller frees), or NULL on error.
    /// Note: PIN/biometric verification should be done at the app layer before calling this.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_export_mnemonic() -> *mut c_char {
        clear_last_error();

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.export_mnemonic() {
            Ok(mnemonic) => to_cstring(mnemonic),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Encrypt data using the keychain.
    ///
    /// Returns base64-encoded ciphertext (caller frees), or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_encrypt(
        path: *const c_char,
        plaintext: *const u8,
        plaintext_len: usize,
    ) -> *mut c_char {
        clear_last_error();

        let path = match read_cstr(path, "path") {
            Ok(v) => v,
            Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
        };

        if plaintext.is_null() && plaintext_len > 0 {
            return set_last_error_and_null(
                "plaintext is null".into(),
                NineSErrorCode::InvalidArgument,
            );
        }

        let plaintext = if plaintext_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) }
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.encrypt(&path, plaintext) {
            Ok(ciphertext) => to_cstring(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &ciphertext,
            )),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Decrypt data using the keychain.
    ///
    /// Input ciphertext should be base64-encoded.
    /// Returns base64-encoded plaintext (caller frees), or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_decrypt(
        path: *const c_char,
        ciphertext_base64: *const c_char,
    ) -> *mut c_char {
        clear_last_error();

        let path = match read_cstr(path, "path") {
            Ok(v) => v,
            Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
        };

        let ciphertext_b64 = match read_cstr(ciphertext_base64, "ciphertext") {
            Ok(v) => v,
            Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
        };

        let ciphertext = match base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &ciphertext_b64,
        ) {
            Ok(v) => v,
            Err(e) => {
                return set_last_error_and_null(
                    format!("invalid base64: {e}"),
                    NineSErrorCode::InvalidArgument,
                )
            }
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.decrypt(&path, &ciphertext) {
            Ok(plaintext) => to_cstring(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &plaintext,
            )),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Sign a message using the keychain.
    ///
    /// key_path: 0 = Nostr, 1 = Vault, 2 = Sync, 3 = Signing
    /// Returns base64-encoded 64-byte signature (caller frees), or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_sign(
        message: *const u8,
        message_len: usize,
        key_path: i32,
    ) -> *mut c_char {
        clear_last_error();

        if message.is_null() && message_len > 0 {
            return set_last_error_and_null(
                "message is null".into(),
                NineSErrorCode::InvalidArgument,
            );
        }

        let message = if message_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(message, message_len) }
        };

        let path = match key_path {
            0 => KeyPath::Nostr,
            1 => KeyPath::Vault,
            2 => KeyPath::Sync,
            3 => KeyPath::Signing,
            _ => {
                return set_last_error_and_null(
                    format!("invalid key_path: {key_path}"),
                    NineSErrorCode::InvalidArgument,
                )
            }
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.sign(message, path) {
            Ok(sig) => to_cstring(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &sig,
            )),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Get the public key for a derivation path.
    ///
    /// key_path: 0 = Nostr, 1 = Vault, 2 = Sync, 3 = Signing
    /// Returns hex-encoded 32-byte public key (caller frees), or NULL on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_public_key(key_path: i32) -> *mut c_char {
        clear_last_error();

        let path = match key_path {
            0 => KeyPath::Nostr,
            1 => KeyPath::Vault,
            2 => KeyPath::Sync,
            3 => KeyPath::Signing,
            _ => {
                return set_last_error_and_null(
                    format!("invalid key_path: {key_path}"),
                    NineSErrorCode::InvalidArgument,
                )
            }
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                return set_last_error_and_null(
                    "keychain lock poisoned".into(),
                    NineSErrorCode::Unknown,
                )
            }
        };

        match keychain.public_key(path) {
            Ok(pubkey) => to_cstring(hex::encode(&pubkey)),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }

    /// Reset the keychain (clear all keys).
    /// Returns 1 on success, 0 on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_reset() -> i32 {
        clear_last_error();

        match KEYCHAIN.lock() {
            Ok(k) => match k.clear() {
                Ok(()) => 1,
                Err(e) => {
                    set_last_error(e.to_string(), NineSErrorCode::Unknown);
                    0
                }
            },
            Err(_) => {
                set_last_error("keychain lock poisoned".into(), NineSErrorCode::Unknown);
                0
            }
        }
    }

    /// Verify an Ed25519 signature.
    ///
    /// # Arguments
    /// * `message` - The original message that was signed
    /// * `message_len` - Length of the message
    /// * `signature` - Base64-encoded 64-byte signature
    /// * `pubkey` - Hex-encoded 32-byte public key
    ///
    /// # Returns
    /// 1 if signature is valid, 0 if invalid, -1 on error.
    #[no_mangle]
    pub extern "C" fn nine_s_keychain_verify(
        message: *const u8,
        message_len: usize,
        signature: *const c_char,
        pubkey: *const c_char,
    ) -> i32 {
        clear_last_error();

        if message.is_null() && message_len > 0 {
            set_last_error("message is null".into(), NineSErrorCode::InvalidArgument);
            return -1;
        }

        let message = if message_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(message, message_len) }
        };

        let sig_b64 = match read_cstr(signature, "signature") {
            Ok(v) => v,
            Err(msg) => {
                set_last_error(msg, NineSErrorCode::InvalidArgument);
                return -1;
            }
        };

        let pubkey_hex = match read_cstr(pubkey, "pubkey") {
            Ok(v) => v,
            Err(msg) => {
                set_last_error(msg, NineSErrorCode::InvalidArgument);
                return -1;
            }
        };

        let sig_bytes =
            match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &sig_b64) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(
                        format!("invalid base64 signature: {e}"),
                        NineSErrorCode::InvalidArgument,
                    );
                    return -1;
                }
            };

        let pubkey_bytes = match hex::decode(&pubkey_hex) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(
                    format!("invalid hex pubkey: {e}"),
                    NineSErrorCode::InvalidArgument,
                );
                return -1;
            }
        };

        let keychain = match KEYCHAIN.lock() {
            Ok(k) => k,
            Err(_) => {
                set_last_error("keychain lock poisoned".into(), NineSErrorCode::Unknown);
                return -1;
            }
        };

        match keychain.verify(message, &sig_bytes, &pubkey_bytes) {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => {
                set_last_error(e.to_string(), NineSErrorCode::Unknown);
                -1
            }
        }
    }
}

// Re-export keychain FFI functions at module level
#[cfg(feature = "wallet")]
pub use keychain_ffi::*;

// =============================================================================
// Crypto Primitives API — Universal Auth Protocol
// =============================================================================

/// Generate cryptographically secure random bytes.
///
/// # Arguments
/// * `out` - Buffer to write random bytes into
/// * `len` - Number of bytes to generate
///
/// # Returns
/// 1 on success, 0 on error.
///
/// # Safety
/// `out` must point to a buffer of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nine_s_random_bytes(out: *mut u8, len: usize) -> i32 {
    clear_last_error();
    if out.is_null() {
        set_last_error("out buffer is null".into(), NineSErrorCode::InvalidArgument);
        return 0;
    }
    if len == 0 {
        return 1; // Nothing to do
    }
    #[cfg(feature = "wallet")]
    {
        let bytes = nine_s_store::crypto::random_bytes(len);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, len);
        1
    }
    #[cfg(not(feature = "wallet"))]
    {
        set_last_error(
            "wallet feature disabled; random_bytes unavailable".into(),
            NineSErrorCode::Unknown,
        );
        0
    }
}

/// Derive a key from a password using Argon2id.
///
/// # Arguments
/// * `password` - Null-terminated password string
/// * `salt` - Salt buffer (must be at least 16 bytes)
/// * `salt_len` - Length of salt
///
/// # Returns
/// Base64-encoded 32-byte derived key (caller frees), or NULL on error.
///
/// # Safety
/// * `password` must be a valid null-terminated C string.
/// * `salt` must point to a buffer of at least `salt_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nine_s_argon2id(
    password: *const c_char,
    salt: *const u8,
    salt_len: usize,
) -> *mut c_char {
    clear_last_error();

    let password_str = match read_cstr(password, "password") {
        Ok(v) => v,
        Err(msg) => return set_last_error_and_null(msg, NineSErrorCode::InvalidArgument),
    };

    if salt.is_null() || salt_len < 16 {
        return set_last_error_and_null(
            "salt must be at least 16 bytes".into(),
            NineSErrorCode::InvalidArgument,
        );
    }

    let salt_bytes = std::slice::from_raw_parts(salt, salt_len);

    #[cfg(feature = "wallet")]
    {
        match nine_s_store::crypto::derive_key_from_password(password_str.as_bytes(), salt_bytes) {
            Ok(key) => to_cstring(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &key.0,
            )),
            Err(e) => set_last_error_and_null(e.to_string(), NineSErrorCode::Unknown),
        }
    }
    #[cfg(not(feature = "wallet"))]
    {
        set_last_error_and_null(
            "wallet feature disabled; argon2id unavailable".into(),
            NineSErrorCode::Unknown,
        )
    }
}

/// Compute HMAC-SHA256 of a message.
///
/// # Arguments
/// * `key` - HMAC key
/// * `key_len` - Length of key
/// * `message` - Message to authenticate
/// * `message_len` - Length of message
///
/// # Returns
/// Base64-encoded 32-byte HMAC (caller frees), or NULL on error.
///
/// # Safety
/// * `key` must point to a buffer of at least `key_len` bytes.
/// * `message` must point to a buffer of at least `message_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nine_s_hmac_sha256(
    key: *const u8,
    key_len: usize,
    message: *const u8,
    message_len: usize,
) -> *mut c_char {
    clear_last_error();

    if key.is_null() && key_len > 0 {
        return set_last_error_and_null("key is null".into(), NineSErrorCode::InvalidArgument);
    }
    if message.is_null() && message_len > 0 {
        return set_last_error_and_null("message is null".into(), NineSErrorCode::InvalidArgument);
    }

    let key_bytes = if key_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(key, key_len)
    };
    let msg_bytes = if message_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(message, message_len)
    };

    #[cfg(feature = "wallet")]
    {
        let mac = nine_s_store::crypto::hmac_sha256(key_bytes, msg_bytes);
        to_cstring(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &mac,
        ))
    }
    #[cfg(not(feature = "wallet"))]
    {
        set_last_error_and_null(
            "wallet feature disabled; hmac_sha256 unavailable".into(),
            NineSErrorCode::Unknown,
        )
    }
}

/// Compare two byte slices in constant time.
///
/// # Arguments
/// * `a` - First buffer
/// * `a_len` - Length of first buffer
/// * `b` - Second buffer
/// * `b_len` - Length of second buffer
///
/// # Returns
/// 1 if equal, 0 if not equal.
///
/// # Safety
/// * `a` must point to a buffer of at least `a_len` bytes.
/// * `b` must point to a buffer of at least `b_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nine_s_constant_time_eq(
    a: *const u8,
    a_len: usize,
    b: *const u8,
    b_len: usize,
) -> i32 {
    clear_last_error();

    // Different lengths means not equal
    if a_len != b_len {
        return 0;
    }

    // Both empty means equal
    if a_len == 0 {
        return 1;
    }

    if a.is_null() || b.is_null() {
        return 0;
    }

    let a_bytes = std::slice::from_raw_parts(a, a_len);
    let b_bytes = std::slice::from_raw_parts(b, b_len);

    #[cfg(feature = "wallet")]
    {
        if nine_s_store::crypto::constant_time_eq(a_bytes, b_bytes) {
            1
        } else {
            0
        }
    }
    #[cfg(not(feature = "wallet"))]
    {
        // Fallback to byte-by-byte comparison (not constant time)
        if a_bytes == b_bytes {
            1
        } else {
            0
        }
    }
}
