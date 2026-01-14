use nine_s_core::namespace::Namespace;
use nine_s_core::watch::WatchPattern;
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "nine-s-demo-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis()
    ));
    std::env::set_var("NINE_S_ROOT", &root);

    let primary = Store::open("primary", &[])?;
    let vault = Store::open("vault", &[])?;

    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(primary))?;
    kernel.mount("/vault", Box::new(vault))?;

    kernel.write("/wallet/balance", json!({"sats": 42}))?;
    kernel.write("/vault/notes/1", json!({"title": "Hello"}))?;

    let balance = kernel.read("/wallet/balance")?.expect("balance");
    println!("Balance: {}", balance.data["sats"]);

    let note = kernel.read("/vault/notes/1")?.expect("note");
    println!("Note: {}", note.data["title"]);

    let pattern = WatchPattern::parse("/vault/**")?;
    let rx = kernel.watch(&pattern)?;
    kernel.write("/vault/notes/2", json!({"title": "Second"}))?;
    let changed = rx.recv()?;
    println!("Vault change: {}", changed.key);

    Ok(())
}
