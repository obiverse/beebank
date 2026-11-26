use once_cell::sync::Lazy;
use serde_json::Value;
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::Mutex;
use tempfile::TempDir;

use nine_s_ffi::{
    nine_s_last_error_code, nine_s_last_error_message, nine_s_store_anchor, nine_s_store_close,
    nine_s_store_list, nine_s_store_open, nine_s_store_read, nine_s_store_restore,
    nine_s_store_write, nine_s_string_free, NineSErrorCode,
};

static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

fn expect_no_error() {
    let err_ptr = nine_s_last_error_message();
    assert!(err_ptr.is_null());
    assert_eq!(nine_s_last_error_code(), NineSErrorCode::Ok);
}

fn cstring(ptr: *mut std::os::raw::c_char) -> String {
    assert!(!ptr.is_null());
    let value = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("utf-8")
        .to_string();
    unsafe { nine_s_string_free(ptr) };
    value
}

#[test]
fn ffi_write_read_list_roundtrip() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());

    let app = CString::new("demo").unwrap();
    let handle = unsafe { nine_s_store_open(app.as_ptr(), ptr::null(), 0) };
    assert!(!handle.is_null());

    let path = CString::new("/wallet/balance").unwrap();
    let json = CString::new("{\"sats\": 7}").unwrap();
    let scroll_json = cstring(nine_s_store_write(handle, path.as_ptr(), json.as_ptr()));
    assert!(scroll_json.contains("/wallet/balance"));

    let read_json = cstring(nine_s_store_read(handle, path.as_ptr()));
    let value: Value = serde_json::from_str(&read_json).unwrap();
    assert_eq!(value["data"]["sats"], 7);

    let prefix = CString::new("/wallet").unwrap();
    let list_json = cstring(nine_s_store_list(handle, prefix.as_ptr()));
    let paths: Vec<String> = serde_json::from_str(&list_json).unwrap();
    assert_eq!(paths, vec!["/wallet/balance".to_string()]);

    nine_s_store_close(handle);
    expect_no_error();
}

#[test]
fn ffi_anchor_and_restore() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());

    let app = CString::new("demo").unwrap();
    let handle = unsafe { nine_s_store_open(app.as_ptr(), ptr::null(), 0) };
    assert!(!handle.is_null());

    let path = CString::new("/wallet/tx").unwrap();
    let json = CString::new("{\"sats\": 1}").unwrap();
    let _ = cstring(nine_s_store_write(handle, path.as_ptr(), json.as_ptr()));
    let anchor_id = cstring(nine_s_store_anchor(handle));

    let json = CString::new("{\"sats\": 2}").unwrap();
    let _ = cstring(nine_s_store_write(handle, path.as_ptr(), json.as_ptr()));

    let anchor_c = CString::new(anchor_id).unwrap();
    let restored = nine_s_store_restore(handle, anchor_c.as_ptr());
    assert_eq!(restored, 1);

    let read_json = cstring(nine_s_store_read(handle, path.as_ptr()));
    let value: Value = serde_json::from_str(&read_json).unwrap();
    assert_eq!(value["data"]["sats"], 1);

    nine_s_store_close(handle);
    expect_no_error();
}

#[test]
fn ffi_invalid_path_sets_error_code() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());

    let app = CString::new("demo").unwrap();
    let handle = unsafe { nine_s_store_open(app.as_ptr(), ptr::null(), 0) };
    assert!(!handle.is_null());

    let path = CString::new("wallet/bad").unwrap();
    let json = CString::new("{\"sats\": 7}").unwrap();
    let result = nine_s_store_write(handle, path.as_ptr(), json.as_ptr());
    assert!(result.is_null());
    assert_eq!(nine_s_last_error_code(), NineSErrorCode::InvalidArgument);

    let err_ptr = nine_s_last_error_message();
    assert!(!err_ptr.is_null());
    unsafe { nine_s_string_free(err_ptr) };

    nine_s_store_close(handle);
}
