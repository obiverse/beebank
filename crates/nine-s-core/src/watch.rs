//! Watch channel abstractions and pattern matching.

use crate::errors::{NineSError, NineSResult};
use crate::path;
use crate::scroll::Scroll;

#[cfg(feature = "std-channel")]
pub type WatchSender = std::sync::mpsc::Sender<Scroll>;
#[cfg(feature = "std-channel")]
pub type WatchReceiver = std::sync::mpsc::Receiver<Scroll>;

#[cfg(not(feature = "std-channel"))]
#[derive(Debug, Clone)]
pub struct WatchReceiver;
#[cfg(not(feature = "std-channel"))]
#[derive(Debug, Clone)]
pub struct WatchSender;

#[cfg(not(feature = "std-channel"))]
impl WatchReceiver {
    pub fn new() -> Self {
        Self
    }
}

/// Represent a parsed watch pattern supporting literal segments, `*`, and `**`
/// matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchPattern {
    raw: String,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    SingleStar,
    DoubleStar,
}

impl WatchPattern {
    /// Parses a pattern string.
    pub fn parse(pattern: &str) -> NineSResult<Self> {
        if pattern == "/" {
            return Ok(Self {
                raw: pattern.to_string(),
                segments: Vec::new(),
            });
        }

        if !pattern.starts_with('/') {
            return Err(NineSError::invalid_path(
                pattern,
                "pattern must start with '/'",
            ));
        }

        let mut segments = Vec::new();
        for raw_segment in pattern.trim_start_matches('/').split('/') {
            let segment = match raw_segment {
                "" => {
                    return Err(NineSError::invalid_path(
                        pattern,
                        "empty pattern segments are not allowed",
                    ))
                }
                "*" => Segment::SingleStar,
                "**" => Segment::DoubleStar,
                literal => {
                    path::validate(&format!("/{literal}"))?;
                    Segment::Literal(literal.to_string())
                }
            };
            segments.push(segment);
        }

        Ok(Self {
            raw: pattern.to_string(),
            segments,
        })
    }

    /// Returns the original pattern string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Checks whether the pattern matches the provided path.
    pub fn matches(&self, path: &str) -> bool {
        if path::validate(path).is_err() {
            return false;
        }
        let path_segments: Vec<_> = path::segments(path).map(ToOwned::to_owned).collect();
        self.matches_segments(0, 0, &path_segments)
    }

    fn matches_segments(
        &self,
        mut pat_idx: usize,
        mut path_idx: usize,
        path_segments: &[String],
    ) -> bool {
        while pat_idx < self.segments.len() {
            match &self.segments[pat_idx] {
                Segment::Literal(lit) => {
                    if path_idx >= path_segments.len() || &path_segments[path_idx] != lit {
                        return false;
                    }
                    pat_idx += 1;
                    path_idx += 1;
                }
                Segment::SingleStar => {
                    if path_idx >= path_segments.len() {
                        return false;
                    }
                    pat_idx += 1;
                    path_idx += 1;
                }
                Segment::DoubleStar => {
                    if pat_idx + 1 == self.segments.len() {
                        return true;
                    }
                    pat_idx += 1;
                    while path_idx <= path_segments.len() {
                        if self.matches_segments(pat_idx, path_idx, path_segments) {
                            return true;
                        }
                        path_idx += 1;
                    }
                    return false;
                }
            }
        }

        path_idx == path_segments.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_patterns() {
        let pattern = WatchPattern::parse("/wallet/*").unwrap();
        assert!(pattern.matches("/wallet/balance"));
        assert!(!pattern.matches("/wallet/tx/1"));

        let deep = WatchPattern::parse("/wallet/**").unwrap();
        assert!(deep.matches("/wallet/tx/1"));
        assert!(deep.matches("/wallet"));
    }
}
