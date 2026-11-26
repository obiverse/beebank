use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::namespace::{Namespace, NamespaceResult};
use nine_s_core::path;
use nine_s_core::scroll::Scroll;
use nine_s_core::watch::{WatchPattern, WatchReceiver};
use serde_json::Value;

use crate::mount::MountTable;
use crate::router;

/// Routes calls to mounted namespaces by prefix.
#[derive(Default)]
pub struct Kernel {
    mounts: MountTable,
}

impl Kernel {
    /// Creates an empty kernel.
    pub fn new() -> Self {
        Self {
            mounts: MountTable::new(),
        }
    }

    /// Mounts a namespace at the given prefix.
    pub fn mount(&mut self, prefix: impl Into<String>, ns: Box<dyn Namespace>) -> NineSResult<()> {
        self.mount_with_priority(prefix, ns, 0)
    }

    /// Mounts a namespace at the given prefix with a priority.
    pub fn mount_with_priority(
        &mut self,
        prefix: impl Into<String>,
        ns: Box<dyn Namespace>,
        priority: i32,
    ) -> NineSResult<()> {
        self.mounts.mount(prefix, ns, priority)
    }

    /// Unmounts the namespace at the given prefix.
    pub fn unmount(&mut self, prefix: &str) -> NineSResult<Option<Box<dyn Namespace>>> {
        self.mounts.unmount(prefix)
    }

    /// Resolves a path to a mounted namespace and the remaining path.
    pub fn resolve<'a>(
        &'a self,
        path: &'a str,
    ) -> Option<(&'a (dyn Namespace + 'static), &'a str)> {
        self.mounts
            .resolve(path)
            .map(|resolved| (resolved.namespace, resolved.remainder))
    }

    fn resolve_or_err<'a>(&'a self, path: &'a str) -> NineSResult<crate::mount::ResolvedMount<'a>> {
        router::resolve(path, &self.mounts)
    }

    fn adjust_scroll_key(prefix: &str, mut scroll: Scroll) -> Scroll {
        if prefix != "/" {
            scroll.key = format!("{prefix}{}", scroll.key);
        }
        scroll
    }
}

impl Namespace for Kernel {
    fn read(&self, path: &str) -> NamespaceResult<Option<Scroll>> {
        path::validate(path)?;
        let resolved = self.resolve_or_err(path)?;
        let result = resolved.namespace.read(resolved.remainder)?;
        Ok(result.map(|scroll| Kernel::adjust_scroll_key(resolved.prefix, scroll)))
    }

    fn write(&self, path: &str, data: Value) -> NamespaceResult<Scroll> {
        path::validate(path)?;
        let resolved = self.resolve_or_err(path)?;
        let scroll = resolved.namespace.write(resolved.remainder, data)?;
        Ok(Kernel::adjust_scroll_key(resolved.prefix, scroll))
    }

    fn write_scroll(&self, mut scroll: Scroll) -> NamespaceResult<Scroll> {
        path::validate(&scroll.key)?;
        let key = scroll.key.clone();
        let resolved = self.resolve_or_err(&key)?;
        scroll.key = resolved.remainder.to_string();
        let written = resolved.namespace.write_scroll(scroll)?;
        Ok(Kernel::adjust_scroll_key(resolved.prefix, written))
    }

    fn list(&self, prefix: &str) -> NamespaceResult<Vec<String>> {
        let prefix = path::normalize_prefix(prefix)?;
        if prefix == "/" {
            let mut all = Vec::new();
            for entry in self.mounts.iter_best_by_prefix() {
                let mount_prefix = &entry.prefix;
                let mut paths = entry.namespace.list("/")?;
                if mount_prefix == "/" {
                    all.append(&mut paths);
                } else {
                    all.extend(paths.drain(..).map(|path| {
                        if path == "/" {
                            mount_prefix.to_string()
                        } else {
                            format!("{mount_prefix}{path}")
                        }
                    }));
                }
            }
            return Ok(all);
        }

        let resolved = match self.mounts.resolve(&prefix) {
            Some(result) => result,
            None => return Ok(Vec::new()),
        };
        let mount_prefix = resolved.prefix;
        let paths = resolved.namespace.list(resolved.remainder)?;
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            if mount_prefix == "/" {
                out.push(path);
            } else if path == "/" {
                out.push(mount_prefix.to_string());
            } else {
                out.push(format!("{mount_prefix}{path}"));
            }
        }
        Ok(out)
    }

    fn watch(&self, pattern: &WatchPattern) -> NamespaceResult<WatchReceiver> {
        #[cfg(feature = "std-channel")]
        {
            use std::thread;

            let (tx, rx) = std::sync::mpsc::channel();
            let mut matched = 0usize;

            for entry in self.mounts.iter_best_by_prefix() {
                let adjusted = match adjust_pattern(pattern, &entry.prefix)? {
                    Some(pattern) => pattern,
                    None => continue,
                };
                matched += 1;
                let local_rx = entry.namespace.watch(&adjusted)?;
                let tx = tx.clone();
                let mount_prefix = entry.prefix.clone();
                thread::spawn(move || {
                    for mut scroll in local_rx.iter() {
                        if mount_prefix != "/" {
                            scroll.key = format!("{mount_prefix}{}", scroll.key);
                        }
                        if tx.send(scroll).is_err() {
                            break;
                        }
                    }
                });
            }

            if matched == 0 {
                return Err(NineSError::Other(
                    "no namespaces matched watch pattern".into(),
                ));
            }

            Ok(rx)
        }
        #[cfg(not(feature = "std-channel"))]
        {
            let _ = pattern;
            Err(NineSError::WatchUnavailable(
                "Kernel::watch requires std-channel feature",
            ))
        }
    }

    fn close(&self) -> NamespaceResult<()> {
        for entry in self.mounts.iter_best_by_prefix() {
            entry.namespace.close()?;
        }
        Ok(())
    }
}

#[cfg(feature = "std-channel")]
fn adjust_pattern(pattern: &WatchPattern, mount_prefix: &str) -> NineSResult<Option<WatchPattern>> {
    let raw = pattern.as_str();
    if raw == "/" {
        return Ok(Some(pattern.clone()));
    }

    if mount_prefix == "/" {
        return Ok(Some(pattern.clone()));
    }

    if path::has_segment_boundary(mount_prefix, raw) {
        let remainder = &raw[mount_prefix.len()..];
        let remainder = if remainder.is_empty() { "/" } else { remainder };
        return Ok(Some(WatchPattern::parse(remainder)?));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nine_s_core::errors::NineSError;
    use serde_json::Value;

    struct MockNamespace;
    impl Namespace for MockNamespace {
        fn read(&self, _path: &str) -> NamespaceResult<Option<Scroll>> {
            Err(NineSError::Other("mock read".into()))
        }

        fn write(&self, _path: &str, _data: Value) -> NamespaceResult<Scroll> {
            Err(NineSError::Other("mock write".into()))
        }

        fn list(&self, _prefix: &str) -> NamespaceResult<Vec<String>> {
            Err(NineSError::Other("mock list".into()))
        }
    }

    #[test]
    fn test_kernel_mount_resolve() {
        let mut kernel = Kernel::new();
        kernel.mount("/", Box::new(MockNamespace)).unwrap();
        kernel.mount("/mnt", Box::new(MockNamespace)).unwrap();
        kernel.mount("/mnt/data", Box::new(MockNamespace)).unwrap();

        assert_eq!(kernel.resolve("/etc/passwd").unwrap().1, "/etc/passwd");
        assert_eq!(kernel.resolve("/mnt/file").unwrap().1, "/file");
        assert_eq!(kernel.resolve("/mnt").unwrap().1, "/");
        assert_eq!(kernel.resolve("/mnt/data/base").unwrap().1, "/base");
        assert_eq!(kernel.resolve("/mnt-data").unwrap().1, "/mnt-data");
    }
}
