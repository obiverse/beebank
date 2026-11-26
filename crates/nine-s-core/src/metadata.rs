//! Scroll metadata descriptors (timestamps, taxonomy, linguistic hints).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Verb tense used in metadata linguistic model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tense {
    Past,
    Present,
    Future,
}

impl Default for Tense {
    fn default() -> Self {
        Self::Present
    }
}

/// Metadata structure capturing the semantic context associated with a scroll.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Metadata {
    // Timestamps
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub synced_at: Option<String>,
    pub expires_at: Option<String>,

    // Lifecycle
    pub deleted: Option<bool>,
    pub version: u64,
    pub hash: Option<String>,

    // Provenance chain (Grey Paper §1.3)
    /// Path to the Form scroll that validates this scroll's data schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_ref: Option<String>,
    /// Path to the Function scroll that produced this scroll.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub produced_by: Option<String>,
    /// Paths to parent scrolls this scroll was derived from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parents: Option<Vec<String>>,

    // Linguistic model
    pub subject: Option<String>,
    pub verb: Option<String>,
    pub object: Option<String>,
    pub tense: Option<Tense>,

    // Taxonomic model
    pub kingdom: Option<String>,
    pub phylum: Option<String>,
    pub class: Option<String>,

    // Custom extensions
    pub extensions: HashMap<String, Value>,
}

impl Metadata {
    /// Creates a new metadata instance with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the monotonic version counter.
    pub fn with_version(mut self, version: u64) -> Self {
        self.version = version;
        self
    }

    pub fn with_hash(mut self, hash: impl Into<String>) -> Self {
        self.hash = Some(hash.into());
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    pub fn with_verb(mut self, verb: impl Into<String>) -> Self {
        self.verb = Some(verb.into());
        self
    }

    pub fn with_object(mut self, object: impl Into<String>) -> Self {
        self.object = Some(object.into());
        self
    }

    pub fn with_tense(mut self, tense: Tense) -> Self {
        self.tense = Some(tense);
        self
    }

    pub fn with_kingdom(mut self, kingdom: impl Into<String>) -> Self {
        self.kingdom = Some(kingdom.into());
        self
    }

    pub fn with_phylum(mut self, phylum: impl Into<String>) -> Self {
        self.phylum = Some(phylum.into());
        self
    }

    pub fn with_class(mut self, class: impl Into<String>) -> Self {
        self.class = Some(class.into());
        self
    }

    pub fn with_extension(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extensions.insert(key.into(), value);
        self
    }

    /// Sets the schema reference (Form scroll that validates this scroll).
    pub fn with_schema_ref(mut self, schema_ref: impl Into<String>) -> Self {
        self.schema_ref = Some(schema_ref.into());
        self
    }

    /// Sets the producer (Function scroll that created this scroll).
    pub fn with_produced_by(mut self, produced_by: impl Into<String>) -> Self {
        self.produced_by = Some(produced_by.into());
        self
    }

    /// Sets the parent scrolls (provenance chain).
    pub fn with_parents(mut self, parents: Vec<String>) -> Self {
        self.parents = Some(parents);
        self
    }

    /// Adds a single parent to the provenance chain.
    pub fn with_parent(mut self, parent: impl Into<String>) -> Self {
        self.parents
            .get_or_insert_with(Vec::new)
            .push(parent.into());
        self
    }
}
