//! Constant-time SHA-256 API key authentication.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::config::KeyEntry;

/// Constant-time comparison of two 32-byte digests.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Compute lowercase hex SHA-256 hash of a raw API key (for storing in config).
pub fn hash_api_key(raw_key: &str) -> String {
    hex::encode(&sha256(raw_key.as_bytes()))
}

#[derive(Debug, Clone)]
pub struct ApiKeyStore {
    keys: Vec<KeyEntry>,
}

impl ApiKeyStore {
    pub fn new(keys: Vec<KeyEntry>) -> Self {
        Self { keys }
    }

    /// Authenticate a raw API key in constant time across all configured entries.
    pub fn authenticate(&self, raw_key: &str) -> Option<&KeyEntry> {
        let digest = sha256(raw_key.as_bytes());
        let mut matched: Option<&KeyEntry> = None;
        for entry in &self.keys {
            if ct_eq_32(&digest, &entry.key_hash) {
                matched = Some(entry);
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_key_auth() {
        let h = hash_api_key("super-secret-read-key");
        let entry = KeyEntry::from_hash_hex("client-1", &h, true, false, 600, 0).unwrap();
        let store = ApiKeyStore::new(vec![entry]);

        let ok = store.authenticate("super-secret-read-key").unwrap();
        assert_eq!(ok.id, "client-1");
        assert!(ok.allow_read);
        assert!(!ok.allow_broadcast);
        assert!(store.authenticate("wrong-key").is_none());
    }
}
