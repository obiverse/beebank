//! Path validation and prefix helpers.

use crate::errors::{NineSError, NineSResult};

/// Ensures the provided path obeys 9S path rules:
/// - non-empty
/// - begins with `/`
/// - no `.` or `..` traversal segments
/// - no double slashes
/// - segment characters limited to `[a-zA-Z0-9_-]`
pub fn validate(path: &str) -> NineSResult<()> {
    if path.is_empty() {
        return Err(NineSError::invalid_path(path, "path cannot be empty"));
    }

    if !path.starts_with('/') {
        return Err(NineSError::invalid_path(path, "path must start with '/'"));
    }

    if path.contains("//") {
        return Err(NineSError::invalid_path(path, "path cannot contain '//'"));
    }

    if path.len() > 1 && path.ends_with('/') {
        return Err(NineSError::invalid_path(path, "path cannot end with '/'"));
    }

    for segment in segments(path) {
        if segment == "." || segment == ".." {
            return Err(NineSError::invalid_path(
                path,
                "path cannot contain '.' or '..'",
            ));
        }

        if !segment.chars().all(is_valid_char) {
            return Err(NineSError::invalid_path(
                path,
                "path segments must be alphanumeric, '_' or '-'",
            ));
        }
    }

    Ok(())
}

/// Returns true if `prefix` matches the beginning of `path` and aligns on a
/// segment boundary.
pub fn has_segment_boundary(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }

    if !path.starts_with(prefix) {
        return false;
    }

    if path.len() == prefix.len() {
        return true;
    }

    path.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Splits a path into logical segments, ignoring the leading `/`.
pub fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty())
}

/// Normalizes a prefix by ensuring it starts with `/` and excluding trailing `/`
/// (except when the prefix is `/` itself).
pub fn normalize_prefix(prefix: &str) -> NineSResult<String> {
    validate(prefix)?;
    if prefix == "/" {
        return Ok("/".to_string());
    }
    Ok(prefix.trim_end_matches('/').to_string())
}

fn is_valid_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_good_paths() {
        assert!(validate("/wallet/balance").is_ok());
        assert!(validate("/wallet/tx/123").is_ok());
        assert!(validate("/").is_ok());
    }

    #[test]
    fn rejects_bad_paths() {
        assert!(validate("").is_err());
        assert!(validate("wallet").is_err());
        assert!(validate("/wallet//balance").is_err());
        assert!(validate("/wallet/../balance").is_err());
        assert!(validate("/wallet/ba$lance").is_err());
        assert!(validate("/wallet/").is_err());
    }

    #[test]
    fn segment_boundaries() {
        assert!(has_segment_boundary("/wallet", "/wallet"));
        assert!(has_segment_boundary("/wallet", "/wallet/balance"));
        assert!(!has_segment_boundary("/wallet", "/walletfoo"));
        assert!(has_segment_boundary("/", "/wallet"));
    }
}
