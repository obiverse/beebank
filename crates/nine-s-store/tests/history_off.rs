//! `set_history(false)` is process-wide, so it gets its own test binary.

use nine_s_core::namespace::Namespace;
use nine_s_store::{set_history, Store};
use serde_json::json;

#[test]
fn with_history_off_writes_keep_no_log_and_restore_refuses() {
    let root = tempfile::tempdir().unwrap();
    std::env::set_var("NINE_S_ROOT", root.path());
    let log = root.path().join("app").join("history").join("patches.jsonl");

    // A store that kept history leaves a log behind.
    let on = Store::open("app", &[]).unwrap();
    on.write("/notes/a", json!({"text": "first"})).unwrap();
    assert!(log.exists());
    drop(on);

    set_history(false);
    let off = Store::open("app", &[]).unwrap();
    // Opening with history off drops the old log...
    assert!(!log.exists());
    // ...writes and reads still work, and add none back.
    off.write("/notes/a", json!({"text": "second"})).unwrap();
    assert_eq!(off.read("/notes/a").unwrap().unwrap().data["text"], "second");
    assert!(!log.exists());
    // Nothing to restore from, so restoring is refused, never a wipe.
    assert!(off.anchor().is_err());
    assert!(off.restore("any").is_err());
    assert_eq!(off.read("/notes/a").unwrap().unwrap().data["text"], "second");
}
