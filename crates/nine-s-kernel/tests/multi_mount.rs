use nine_s_core::namespace::Namespace;
use nine_s_core::watch::WatchPattern;
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use once_cell::sync::Lazy;
use serde_json::json;
use std::sync::Mutex;
use tempfile::TempDir;

static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

fn temp_root() -> (TempDir, std::sync::MutexGuard<'static, ()>) {
    let guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = TempDir::new().expect("tempdir");
    std::env::set_var("NINE_S_ROOT", dir.path());
    (dir, guard)
}

#[test]
fn kernel_routes_across_multiple_mounts() {
    let (_dir, _guard) = temp_root();

    let primary = Store::open("primary", &[]).unwrap();
    let vault = Store::open("vault", &[]).unwrap();

    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(primary)).unwrap();
    kernel.mount("/vault", Box::new(vault)).unwrap();

    kernel.write("/wallet/balance", json!({"sats": 1})).unwrap();
    kernel
        .write("/vault/notes/1", json!({"title": "One"}))
        .unwrap();

    let primary_store = Store::open("primary", &[]).unwrap();
    let vault_store = Store::open("vault", &[]).unwrap();

    let balance = primary_store.read("/wallet/balance").unwrap().unwrap();
    assert_eq!(balance.data["sats"], 1);

    let note = vault_store.read("/notes/1").unwrap().unwrap();
    assert_eq!(note.data["title"], "One");

    let paths = kernel.list("/vault").unwrap();
    assert_eq!(paths, vec!["/vault/notes/1".to_string()]);
}

#[test]
fn kernel_watch_matches_mount_prefix() {
    let (_dir, _guard) = temp_root();

    let primary = Store::open("primary", &[]).unwrap();
    let vault = Store::open("vault", &[]).unwrap();

    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(primary)).unwrap();
    kernel.mount("/vault", Box::new(vault)).unwrap();

    let pattern = WatchPattern::parse("/vault/**").unwrap();
    let rx = kernel.watch(&pattern).unwrap();

    kernel
        .write("/vault/notes/2", json!({"title": "Two"}))
        .unwrap();

    let changed = rx
        .recv_timeout(std::time::Duration::from_millis(100))
        .unwrap();
    assert_eq!(changed.key, "/vault/notes/2");
}
