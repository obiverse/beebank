//! Scroll data structure and builder helpers.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::constants;
use crate::metadata::{Metadata, Tense};

/// Primary data structure flowing through the 9S protocol. Every piece of data
/// is represented as a scroll with a path (`key`), type hint, metadata, and
/// arbitrary JSON payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Scroll {
    pub key: String,

    #[serde(rename = "type")]
    pub type_: String,

    pub metadata: Metadata,
    pub data: Value,
}

impl Scroll {
    /// Creates a new scroll with generic type.
    pub fn new(key: impl Into<String>, data: Value) -> Self {
        Self::typed(key, data, constants::GENERIC)
    }

    /// Creates a scroll with a specific type hint.
    pub fn typed(key: impl Into<String>, data: Value, type_: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            type_: type_.into(),
            metadata: Metadata::default(),
            data,
        }
    }

    /// Convenience for creating a scroll with unit payload.
    pub fn empty(key: impl Into<String>) -> Self {
        Self::new(key, json!({}))
    }

    /// Sets the type hint.
    pub fn set_type(mut self, type_: impl Into<String>) -> Self {
        self.type_ = type_.into();
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.metadata.subject = Some(subject.into());
        self
    }

    pub fn with_verb(mut self, verb: impl Into<String>) -> Self {
        self.metadata.verb = Some(verb.into());
        self
    }

    pub fn with_object(mut self, object: impl Into<String>) -> Self {
        self.metadata.object = Some(object.into());
        self
    }

    pub fn with_tense(mut self, tense: Tense) -> Self {
        self.metadata.tense = Some(tense);
        self
    }

    pub fn with_kingdom(mut self, kingdom: impl Into<String>) -> Self {
        self.metadata.kingdom = Some(kingdom.into());
        self
    }

    pub fn with_class(mut self, class: impl Into<String>) -> Self {
        self.metadata.class = Some(class.into());
        self
    }

    pub fn with_phylum(mut self, phylum: impl Into<String>) -> Self {
        self.metadata.phylum = Some(phylum.into());
        self
    }

    pub fn with_metadata(mut self, metadata: Metadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn with_extension(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.extensions.insert(key.into(), value);
        self
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn data(&self) -> &Value {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::NOTE;

    #[test]
    fn builds_typed_scroll() {
        let scroll = Scroll::typed("/vault/notes/1", json!({"title": "hi"}), NOTE)
            .with_subject("user:local")
            .with_verb(constants::VERB_CREATES)
            .with_tense(Tense::Past)
            .with_extension("pinned", json!(true));

        assert_eq!(scroll.type_, NOTE);
        assert_eq!(scroll.metadata.subject.as_deref(), Some("user:local"));
        assert_eq!(scroll.metadata.extensions.get("pinned"), Some(&json!(true)));
    }
}
