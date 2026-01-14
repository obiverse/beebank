//! Well-known scroll types, verbs, and taxonomy constants from the protocol.

// Scroll types
pub const GENERIC: &str = "scroll/generic@v1";
pub const NOTE: &str = "vault/note@v1";
pub const CONTACT: &str = "contacts/card@v1";
pub const MESSAGE: &str = "chat/message@v1";
pub const TX: &str = "wallet/tx@v1";
pub const LN_INVOICE: &str = "ln/invoice@v1";

// Kingdoms
pub const KINGDOM_FINANCIAL: &str = "financial";
pub const KINGDOM_CONTENT: &str = "content";
pub const KINGDOM_SECURITY: &str = "security";
pub const KINGDOM_SYSTEM: &str = "system";

// Verbs
pub const VERB_CREATES: &str = "creates";
pub const VERB_UPDATES: &str = "updates";
pub const VERB_DELETES: &str = "deletes";
pub const VERB_SENDS: &str = "sends";
pub const VERB_RECEIVES: &str = "receives";
