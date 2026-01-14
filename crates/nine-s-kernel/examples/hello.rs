use nine_s_core::namespace::Namespace;
use nine_s_core::watch::WatchPattern;
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open("demo", &[])?;
    let mut kernel = Kernel::new();
    kernel.mount("/", Box::new(store))?;

    kernel.write("/wallet/balance", json!({"sats": 42}))?;
    let scroll = kernel.read("/wallet/balance")?.expect("scroll exists");
    println!("Balance: {}", scroll.data["sats"]);

    let pattern = WatchPattern::parse("/wallet/**")?;
    let rx = kernel.watch(&pattern)?;
    kernel.write("/wallet/tx/1", json!({"sats": 1}))?;
    let changed = rx.recv()?;
    println!("Changed: {}", changed.key);

    Ok(())
}
