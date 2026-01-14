//! Routing helpers for resolving mount entries.

use nine_s_core::errors::{NineSError, NineSResult};

use crate::mount::{MountTable, ResolvedMount};

/// Resolves the namespace prefix and remainder for a path.
pub fn resolve<'a>(path: &'a str, mounts: &'a MountTable) -> NineSResult<ResolvedMount<'a>> {
    mounts
        .resolve(path)
        .ok_or_else(|| NineSError::Other("no namespace mounted for path".into()))
}
