//! Sealed scroll envelopes for `beescroll://` URIs.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::scroll::Scroll;
use serde::{Deserialize, Serialize};

use crate::crypto;

const PREFIX: &str = "beescroll://v1/";
const CURRENT_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "encoding", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // Plain variant not boxed for simpler serialization
enum SealedPayload {
    Plain { scroll: Scroll },
    Encrypted { nonce: String, ciphertext: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct SealedEnvelope {
    version: u8,
    created_at_ms: u128,
    payload: SealedPayload,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SealedScroll {
    uri: String,
}

impl SealedScroll {
    /// Creates a sealed URI with an unencrypted payload.
    pub fn seal(scroll: &Scroll) -> NineSResult<Self> {
        Self::seal_with_key(scroll, None)
    }

    /// Creates a sealed URI, encrypting when a key is provided.
    pub fn seal_with_key(
        scroll: &Scroll,
        key: Option<&crypto::DerivedKey>,
    ) -> NineSResult<Self> {
        let payload = match key {
            Some(key) => {
                #[cfg(feature = "wallet")]
                {
                    let bytes = serde_json::to_vec(scroll)?;
                    let (nonce, ciphertext) = crypto::encrypt(key, &bytes)?;
                    SealedPayload::Encrypted {
                        nonce: encode_base64(&nonce),
                        ciphertext: encode_base64(&ciphertext),
                    }
                }
                #[cfg(not(feature = "wallet"))]
                {
                    let _ = key;
                    return Err(NineSError::Other(
                        "wallet feature disabled; cannot seal encrypted scroll".into(),
                    ));
                }
            }
            None => SealedPayload::Plain {
                scroll: scroll.clone(),
            },
        };

        let envelope = SealedEnvelope {
            version: CURRENT_VERSION,
            created_at_ms: now_ms(),
            payload,
        };
        let bytes = serde_json::to_vec(&envelope)?;
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        Ok(Self {
            uri: format!("{PREFIX}{encoded}"),
        })
    }

    /// Parses an existing sealed URI.
    pub fn from_uri(uri: &str) -> NineSResult<Self> {
        if !uri.starts_with(PREFIX) {
            return Err(NineSError::Other("invalid sealed scroll prefix".into()));
        }
        Ok(Self {
            uri: uri.to_string(),
        })
    }

    /// Returns the full sealed URI.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Returns the envelope version (0 if legacy payload without envelope).
    pub fn version(&self) -> NineSResult<u8> {
        Ok(decode_envelope(&self.uri)?.version)
    }

    /// Returns the envelope creation timestamp in ms (0 if legacy payload).
    pub fn created_at_ms(&self) -> NineSResult<u128> {
        Ok(decode_envelope(&self.uri)?.created_at_ms)
    }

    /// Returns true if the payload was sealed without an envelope.
    pub fn is_legacy(&self) -> NineSResult<bool> {
        Ok(self.version()? == 0)
    }

    /// Reseals to the latest envelope version, preserving encryption if a key is provided.
    pub fn migrate_to_latest(&self, key: Option<&crypto::DerivedKey>) -> NineSResult<Self> {
        let envelope = decode_envelope(&self.uri)?;
        if envelope.version == CURRENT_VERSION {
            return Ok(self.clone());
        }
        let scroll = self.open_with_key(key)?;
        Self::seal_with_key(&scroll, key)
    }

    /// Opens a sealed URI without decryption.
    pub fn open(&self) -> NineSResult<Scroll> {
        self.open_with_key(None)
    }

    /// Opens a sealed URI, decrypting if needed.
    pub fn open_with_key(&self, key: Option<&crypto::DerivedKey>) -> NineSResult<Scroll> {
        let envelope = decode_envelope(&self.uri)?;
        match envelope.payload {
            SealedPayload::Plain { scroll } => Ok(scroll),
            SealedPayload::Encrypted { nonce, ciphertext } => {
                let key = key.ok_or_else(|| {
                    NineSError::Other("sealed scroll is encrypted but no key provided".into())
                })?;
                #[cfg(feature = "wallet")]
                {
                    let nonce = decode_base64(&nonce)?;
                    let ciphertext = decode_base64(&ciphertext)?;
                    let nonce = nonce
                        .as_slice()
                        .try_into()
                        .map_err(|_| NineSError::Other("invalid nonce size".into()))?;
                    let plaintext = crypto::decrypt(key, nonce, &ciphertext)?;
                    Ok(serde_json::from_slice(&plaintext)?)
                }
                #[cfg(not(feature = "wallet"))]
                {
                    let _ = (nonce, ciphertext, key);
                    Err(NineSError::Other(
                        "wallet feature disabled; cannot open encrypted scroll".into(),
                    ))
                }
            }
        }
    }
}

struct DecodedEnvelope {
    version: u8,
    created_at_ms: u128,
    payload: SealedPayload,
}

fn decode_envelope(uri: &str) -> NineSResult<DecodedEnvelope> {
    if !uri.starts_with(PREFIX) {
        return Err(NineSError::Other("invalid sealed scroll prefix".into()));
    }
    let payload = &uri[PREFIX.len()..];
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| NineSError::Other("invalid base64 payload".into()))?;
    if let Ok(envelope) = serde_json::from_slice::<SealedEnvelope>(&bytes) {
        return Ok(DecodedEnvelope {
            version: envelope.version,
            created_at_ms: envelope.created_at_ms,
            payload: envelope.payload,
        });
    }
    let payload = serde_json::from_slice::<SealedPayload>(&bytes)?;
    Ok(DecodedEnvelope {
        version: 0,
        created_at_ms: 0,
        payload,
    })
}

#[cfg(feature = "wallet")]
fn encode_base64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(feature = "wallet")]
fn decode_base64(value: &str) -> NineSResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| NineSError::Other("invalid base64 payload".into()))
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "wallet")]
    use proptest::prelude::*;
    #[cfg(feature = "wallet")]
    use proptest::prop_assert_eq;
    #[cfg(feature = "wallet")]
    use serde_json::Value;
    use serde_json::json;

    #[test]
    fn seal_and_open_plain_scroll() {
        let scroll = Scroll::new("/wallet/balance", json!({"sats": 7}));
        let sealed = SealedScroll::seal(&scroll).unwrap();
        let opened = sealed.open().unwrap();
        assert_eq!(opened, scroll);
        assert_eq!(sealed.version().unwrap(), 1);
        assert!(sealed.created_at_ms().unwrap() > 0);
    }

    #[test]
    fn rejects_invalid_prefix() {
        let result = SealedScroll::from_uri("invalid://payload");
        assert!(result.is_err());
    }

    #[test]
    fn opens_legacy_payload_without_envelope() {
        let scroll = Scroll::new("/wallet/legacy", json!({"sats": 1}));
        let payload = SealedPayload::Plain {
            scroll: scroll.clone(),
        };
        let bytes = serde_json::to_vec(&payload).unwrap();
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        let uri = format!("{PREFIX}{encoded}");
        let sealed = SealedScroll::from_uri(&uri).unwrap();
        let opened = sealed.open().unwrap();
        assert_eq!(opened, scroll);
        assert_eq!(sealed.version().unwrap(), 0);
        let migrated = sealed.migrate_to_latest(None).unwrap();
        assert_eq!(migrated.version().unwrap(), CURRENT_VERSION);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn seal_and_open_encrypted_scroll() {
        let scroll = Scroll::new("/wallet/secret", json!({"sats": 99}));
        let key = crypto::derive_key(b"master", b"app").unwrap();
        let sealed = SealedScroll::seal_with_key(&scroll, Some(&key)).unwrap();
        let opened = sealed.open_with_key(Some(&key)).unwrap();
        assert_eq!(opened, scroll);
    }

    #[cfg(feature = "wallet")]
    proptest! {
        #[test]
        fn prop_seal_encrypted_roundtrip(value in json_value_strategy()) {
            let scroll = Scroll::new("/wallet/secret", value.clone());
            let key = crypto::derive_key(b"master", b"app").unwrap();
            let sealed = SealedScroll::seal_with_key(&scroll, Some(&key)).unwrap();
            let opened = sealed.open_with_key(Some(&key)).unwrap();
            prop_assert_eq!(opened, scroll);
        }
    }

    #[cfg(feature = "wallet")]
    fn json_value_strategy() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|v| Value::Number(v.into())),
            "[-_a-zA-Z0-9]{0,8}".prop_map(Value::String),
        ];
        leaf.prop_recursive(3, 32, 8, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::btree_map("[-_a-zA-Z0-9]{0,8}", inner, 0..4)
                    .prop_map(|map| {
                        let mut obj = serde_json::Map::new();
                        for (k, v) in map {
                            obj.insert(k, v);
                        }
                        Value::Object(obj)
                    })
            ]
        })
    }
}
