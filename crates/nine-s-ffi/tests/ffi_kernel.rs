use once_cell::sync::Lazy;
use serde_json::Value;
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::Mutex;
use tempfile::TempDir;

use nine_s_ffi::{
    nine_s_kernel_close, nine_s_kernel_list, nine_s_kernel_mount_store, nine_s_kernel_new,
    nine_s_kernel_read, nine_s_kernel_watch, nine_s_kernel_write, nine_s_last_error_message,
    nine_s_store_close, nine_s_store_open, nine_s_string_free, nine_s_watch_close,
    nine_s_watch_next_timeout, nine_s_watch_next_try,
};

static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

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
fn ffi_kernel_mount_and_watch() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());

    let primary = CString::new("primary").unwrap();
    let vault = CString::new("vault").unwrap();
    let primary_handle = unsafe { nine_s_store_open(primary.as_ptr(), ptr::null(), 0) };
    let vault_handle = unsafe { nine_s_store_open(vault.as_ptr(), ptr::null(), 0) };
    assert!(!primary_handle.is_null());
    assert!(!vault_handle.is_null());

    let kernel = nine_s_kernel_new();
    assert!(!kernel.is_null());

    let root_prefix = CString::new("/").unwrap();
    let vault_prefix = CString::new("/vault").unwrap();
    assert_eq!(
        nine_s_kernel_mount_store(kernel, root_prefix.as_ptr(), primary_handle, 0),
        1
    );
    assert_eq!(
        nine_s_kernel_mount_store(kernel, vault_prefix.as_ptr(), vault_handle, 0),
        1
    );

    let path = CString::new("/vault/notes/1").unwrap();
    let json = CString::new("{\"title\":\"One\"}").unwrap();
    let _ = cstring(nine_s_kernel_write(kernel, path.as_ptr(), json.as_ptr()));

    let read_json = cstring(nine_s_kernel_read(kernel, path.as_ptr()));
    let value: Value = serde_json::from_str(&read_json).unwrap();
    assert_eq!(value["data"]["title"], "One");

    let list_prefix = CString::new("/vault").unwrap();
    let list_json = cstring(nine_s_kernel_list(kernel, list_prefix.as_ptr()));
    let paths: Vec<String> = serde_json::from_str(&list_json).unwrap();
    assert_eq!(paths, vec!["/vault/notes/1".to_string()]);

    let pattern = CString::new("/vault/**").unwrap();
    let watch = nine_s_kernel_watch(kernel, pattern.as_ptr());
    assert!(!watch.is_null());

    let empty = nine_s_watch_next_try(watch);
    assert!(empty.is_null());
    let err_ptr = nine_s_last_error_message();
    assert!(err_ptr.is_null());

    let json = CString::new("{\"title\":\"Two\"}").unwrap();
    let path2 = CString::new("/vault/notes/2").unwrap();
    let _ = cstring(nine_s_kernel_write(kernel, path2.as_ptr(), json.as_ptr()));

    let event_json = cstring(nine_s_watch_next_timeout(watch, 100));
    let event: Value = serde_json::from_str(&event_json).unwrap();
    assert_eq!(event["key"], "/vault/notes/2");

    nine_s_watch_close(watch);
    nine_s_kernel_close(kernel);
    nine_s_store_close(primary_handle);
    nine_s_store_close(vault_handle);
}
