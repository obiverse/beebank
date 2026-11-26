//! Mount table entries and priority-based resolution.

use std::collections::BTreeMap;

use nine_s_core::errors::NineSResult;
use nine_s_core::namespace::Namespace;
use nine_s_core::path;

/// Represents a mounted namespace path.
pub struct MountEntry {
    pub prefix: String,
    pub priority: i32,
    pub namespace: Box<dyn Namespace>,
}

/// Resolved namespace target and remainder path.
pub struct ResolvedMount<'a> {
    pub prefix: &'a str,
    pub remainder: &'a str,
    pub namespace: &'a (dyn Namespace + 'static),
}

/// Mount table with priority-aware routing.
pub struct MountTable {
    entries: Vec<MountEntry>,
}

impl MountTable {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn mount(
        &mut self,
        prefix: impl Into<String>,
        namespace: Box<dyn Namespace>,
        priority: i32,
    ) -> NineSResult<()> {
        let prefix = path::normalize_prefix(&prefix.into())?;
        self.entries.push(MountEntry {
            prefix,
            priority,
            namespace,
        });
        Ok(())
    }

    pub fn unmount(&mut self, prefix: &str) -> NineSResult<Option<Box<dyn Namespace>>> {
        let prefix = path::normalize_prefix(prefix)?;
        let mut best_idx: Option<usize> = None;
        let mut best_priority = i32::MIN;

        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.prefix == prefix {
                if entry.priority > best_priority {
                    best_priority = entry.priority;
                    best_idx = Some(idx);
                } else if entry.priority == best_priority {
                    best_idx = Some(idx);
                }
            }
        }

        Ok(best_idx.map(|idx| self.entries.remove(idx).namespace))
    }

    pub fn resolve<'a>(&'a self, path: &'a str) -> Option<ResolvedMount<'a>> {
        let mut best_idx: Option<usize> = None;
        let mut best_priority = i32::MIN;
        let mut best_len = 0usize;

        for (idx, entry) in self.entries.iter().enumerate() {
            if !path::has_segment_boundary(&entry.prefix, path) {
                continue;
            }
            let len = entry.prefix.len();
            if entry.priority > best_priority
                || (entry.priority == best_priority && len > best_len)
                || (entry.priority == best_priority && len == best_len && best_idx < Some(idx))
            {
                best_priority = entry.priority;
                best_len = len;
                best_idx = Some(idx);
            }
        }

        best_idx.map(|idx| {
            let entry = &self.entries[idx];
            let remainder = remainder_for(&entry.prefix, path);
            ResolvedMount {
                prefix: entry.prefix.as_str(),
                remainder,
                namespace: entry.namespace.as_ref(),
            }
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = &MountEntry> {
        self.entries.iter()
    }

    pub fn iter_best_by_prefix(&self) -> Vec<&MountEntry> {
        let mut best: BTreeMap<String, (usize, i32)> = BTreeMap::new();

        for (idx, entry) in self.entries.iter().enumerate() {
            match best.get(&entry.prefix) {
                Some((best_idx, best_priority)) => {
                    if entry.priority > *best_priority
                        || (entry.priority == *best_priority && idx > *best_idx)
                    {
                        best.insert(entry.prefix.clone(), (idx, entry.priority));
                    }
                }
                None => {
                    best.insert(entry.prefix.clone(), (idx, entry.priority));
                }
            }
        }

        best.into_iter()
            .map(|(_prefix, (idx, _))| &self.entries[idx])
            .collect()
    }
}

impl Default for MountTable {
    fn default() -> Self {
        Self::new()
    }
}

fn remainder_for<'a>(prefix: &'a str, path: &'a str) -> &'a str {
    if prefix == "/" {
        return path;
    }
    let remainder = &path[prefix.len()..];
    if remainder.is_empty() {
        "/"
    } else {
        remainder
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nine_s_core::errors::NineSError;
    use serde_json::Value;

    struct MockNamespace(&'static str);

    impl Namespace for MockNamespace {
        fn read(&self, _path: &str) -> Result<Option<nine_s_core::scroll::Scroll>, NineSError> {
            Err(NineSError::Other(self.0.to_string()))
        }

        fn write(
            &self,
            _path: &str,
            _data: Value,
        ) -> Result<nine_s_core::scroll::Scroll, NineSError> {
            Err(NineSError::Other(self.0.to_string()))
        }

        fn list(&self, _prefix: &str) -> Result<Vec<String>, NineSError> {
            Err(NineSError::Other(self.0.to_string()))
        }
    }

    #[test]
    fn resolves_longest_prefix() {
        let mut mounts = MountTable::new();
        mounts
            .mount("/", Box::new(MockNamespace("root")), 0)
            .unwrap();
        mounts
            .mount("/mnt", Box::new(MockNamespace("mnt")), 0)
            .unwrap();
        mounts
            .mount("/mnt/data", Box::new(MockNamespace("data")), 0)
            .unwrap();

        let resolved = mounts.resolve("/mnt/data/alpha").unwrap();
        assert_eq!(resolved.prefix, "/mnt/data");
        assert_eq!(resolved.remainder, "/alpha");
    }

    #[test]
    fn priority_beats_prefix_length() {
        let mut mounts = MountTable::new();
        mounts
            .mount("/mnt/data", Box::new(MockNamespace("data")), 0)
            .unwrap();
        mounts
            .mount("/mnt", Box::new(MockNamespace("mnt")), 10)
            .unwrap();

        let resolved = mounts.resolve("/mnt/data/alpha").unwrap();
        assert_eq!(resolved.prefix, "/mnt");
    }

    #[test]
    fn unmount_removes_highest_priority() {
        let mut mounts = MountTable::new();
        mounts
            .mount("/mnt", Box::new(MockNamespace("low")), 0)
            .unwrap();
        mounts
            .mount("/mnt", Box::new(MockNamespace("high")), 5)
            .unwrap();

        let removed = mounts.unmount("/mnt").unwrap();
        assert!(removed.is_some());
        let resolved = mounts.resolve("/mnt/test").unwrap();
        assert_eq!(resolved.prefix, "/mnt");
    }
}
