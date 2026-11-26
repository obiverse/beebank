use nine_s_core::namespace::Namespace;
use nine_s_core::watch::WatchPattern;
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use once_cell::sync::Lazy;
use serde_json::json;
use std::sync::Mutex;
use tempfile::TempDir;

static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

fn temp_store() -> (TempDir, Store, std::sync::MutexGuard<'static, ()>) {
    let guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());
    let store = Store::open("demo", &[]).expect("store");
    (dir, store, guard)
}

#[test]
fn kernel_routes_store_operations() {
    let (_dir, store, _guard) = temp_store();
    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(store)).unwrap();

    kernel
        .write("/wallet/balance", json!({"sats": 10}))
        .unwrap();
    let scroll = kernel.read("/wallet/balance").unwrap().unwrap();
    assert_eq!(scroll.data["sats"], 10);

    let paths = kernel.list("/wallet").unwrap();
    assert_eq!(paths, vec!["/wallet/balance".to_string()]);
}

#[test]
fn kernel_watch_forwards_events() {
    let (_dir, store, _guard) = temp_store();
    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(store)).unwrap();

    let pattern = WatchPattern::parse("/wallet/**").unwrap();
    let rx = kernel.watch(&pattern).unwrap();

    kernel.write("/wallet/tx/1", json!({"sats": 1})).unwrap();
    let scroll = rx
        .recv_timeout(std::time::Duration::from_millis(100))
        .unwrap();
    assert_eq!(scroll.key, "/wallet/tx/1");
}
