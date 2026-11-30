//! Patch history sequencing backed by a JSONL file with optional encryption.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::scroll::Scroll;
use serde::{Deserialize, Serialize};

use crate::crypto::DerivedKey;
use crate::patch::Patch;

/// History entry recording a patch and its sequence number.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryEntry {
    pub seq: u64,
    pub path: String,
    pub patch: Patch,
    /// Full scroll snapshot for metadata preservation (optional for backward compat).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scroll_snapshot: Option<Scroll>,
}

/// Stored history entry with optional encryption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "encoding", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // Plain variant not boxed for simpler serialization
pub enum StoredHistoryEntry {
    /// Plaintext entry (no encryption key provided).
    Plain { entry: HistoryEntry },
    /// Encrypted entry (wallet feature with key).
    Encrypted { nonce: String, ciphertext: String },
}

static HISTORY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Whether stores opened from now on in this process keep a history log
/// (what `Store::anchor` and `Store::restore` need). On by default.
///
/// An app that never anchors or restores (BeeWallet) turns it off before
/// opening any store: each write then skips a second encrypted copy and a
/// second fsync, opening skips reading and decrypting the whole log, and the
/// old log file is deleted, so a deleted note is gone rather than kept in
/// history forever.
pub fn set_history(enabled: bool) {
    HISTORY.store(enabled, std::sync::atomic::Ordering::SeqCst);
}

/// History log backed by a JSONL file with optional encryption.
#[derive(Debug)]
pub struct HistoryLog {
    entries: VecDeque<HistoryEntry>,
    next_seq: u64,
    path: PathBuf,
    key: Option<DerivedKey>,
    /// Opened while history was off: records nothing.
    off: bool,
}

impl HistoryLog {
    /// Loads history without encryption (backward compatible).
    pub fn load(path: &Path) -> NineSResult<Self> {
        Self::load_with_key(path, None)
    }

    /// Loads history with optional decryption key.
    pub fn load_with_key(path: &Path, key: Option<DerivedKey>) -> NineSResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut entries = VecDeque::new();
        let mut next_seq = 0u64;

        if !HISTORY.load(std::sync::atomic::Ordering::SeqCst) {
            if path.exists() {
                fs::remove_file(path)?;
            }
            return Ok(Self { entries, next_seq, path: path.to_path_buf(), key, off: true });
        }

        if path.exists() {
            let data = fs::read_to_string(path)?;
            for line in data.lines().filter(|line| !line.trim().is_empty()) {
                let entry = Self::decode_line(line, key.as_ref())?;
                next_seq = next_seq.max(entry.seq.saturating_add(1));
                entries.push_back(entry);
            }
        }

        Ok(Self {
            entries,
            next_seq,
            path: path.to_path_buf(),
            key,
            off: false,
        })
    }

    /// Opened with history off: nothing is recorded or available.
    pub fn is_off(&self) -> bool {
        self.off
    }

    /// Decodes a single history line, handling both old and new formats.
    fn decode_line(line: &str, key: Option<&DerivedKey>) -> NineSResult<HistoryEntry> {
        // Try new StoredHistoryEntry format first
        if let Ok(stored) = serde_json::from_str::<StoredHistoryEntry>(line) {
            return match stored {
                StoredHistoryEntry::Plain { entry } => Ok(entry),
                StoredHistoryEntry::Encrypted { nonce, ciphertext } => {
                    let key = key.ok_or_else(|| {
                        NineSError::Other("encrypted history but no key provided".into())
                    })?;
                    Self::decrypt_entry(key, &nonce, &ciphertext)
                }
            };
        }

        // Fallback: parse as plain HistoryEntry (v1 format, backward compat)
        Ok(serde_json::from_str(line)?)
    }

    #[cfg(feature = "wallet")]
    fn decrypt_entry(key: &DerivedKey, nonce: &str, ciphertext: &str) -> NineSResult<HistoryEntry> {
        use crate::crypto::{decode_base64, decrypt};
        let nonce_bytes = decode_base64(nonce)?;
        let ciphertext_bytes = decode_base64(ciphertext)?;
        let nonce: &[u8; 12] = nonce_bytes
            .as_slice()
            .try_into()
            .map_err(|_| NineSError::Other("invalid nonce size".into()))?;
        let plaintext = decrypt(key, nonce, &ciphertext_bytes)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    #[cfg(not(feature = "wallet"))]
    fn decrypt_entry(
        _key: &DerivedKey,
        _nonce: &str,
        _ciphertext: &str,
    ) -> NineSResult<HistoryEntry> {
        Err(NineSError::Other(
            "wallet feature required for encrypted history".into(),
        ))
    }

    /// Appends entry without scroll snapshot (backward compatible).
    pub fn append(&mut self, path: impl Into<String>, patch: Patch) -> NineSResult<HistoryEntry> {
        self.append_scroll(path, patch, None)
    }

    /// Appends entry with optional scroll snapshot for metadata preservation.
    pub fn append_scroll(
        &mut self,
        path: impl Into<String>,
        patch: Patch,
        scroll_snapshot: Option<Scroll>,
    ) -> NineSResult<HistoryEntry> {
        let entry = HistoryEntry {
            seq: self.next_seq,
            path: path.into(),
            patch,
            scroll_snapshot,
        };
        self.next_seq += 1;
        self.entries.push_back(entry.clone());

        let line = self.encode_entry(&entry)?;
        self.append_line(&line)?;

        Ok(entry)
    }

    /// Encodes entry for storage, encrypting if key is present.
    fn encode_entry(&self, entry: &HistoryEntry) -> NineSResult<String> {
        match &self.key {
            Some(key) => Self::encrypt_entry(key, entry),
            None => {
                let stored = StoredHistoryEntry::Plain {
                    entry: entry.clone(),
                };
                Ok(serde_json::to_string(&stored)?)
            }
        }
    }

    #[cfg(feature = "wallet")]
    fn encrypt_entry(key: &DerivedKey, entry: &HistoryEntry) -> NineSResult<String> {
        use crate::crypto::{encode_base64, encrypt};
        let bytes = serde_json::to_vec(entry)?;
        let (nonce, ciphertext) = encrypt(key, &bytes)?;
        let stored = StoredHistoryEntry::Encrypted {
            nonce: encode_base64(&nonce),
            ciphertext: encode_base64(&ciphertext),
        };
        Ok(serde_json::to_string(&stored)?)
    }

    #[cfg(not(feature = "wallet"))]
    fn encrypt_entry(_key: &DerivedKey, _entry: &HistoryEntry) -> NineSResult<String> {
        Err(NineSError::Other(
            "wallet feature required for encrypted history".into(),
        ))
    }

    /// Appends a line to the history file with fsync for durability.
    fn append_line(&self, line: &str) -> NineSResult<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?; // Ensure durability
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &HistoryEntry> {
        self.entries.iter()
    }

    pub fn last_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }
}
