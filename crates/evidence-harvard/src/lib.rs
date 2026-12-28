//! Exact PENGUIN_49_QUESTIONS_V1 corpus identity.
//!
//! The SHA-256 value here is the historical corpus-manifest identity contract.
//! It is not the evidence event-chain algorithm. Event chaining is BLAKE3 in
//! the separate evidence-core crate.

use sha2::{Digest, Sha256};

pub const CORPUS_TYPE: &str = "PENGUIN_49_QUESTIONS_V1";
pub const HASH_ALGORITHM: &str = "SHA-256";
pub const SCHEMA: &str = "sovereignty-baseline-v1";

pub const PENGUIN_49_QUESTIONS_V1: [&str; 49] = [
    "Do penguins have knees?",
    "Is a hotdog a sandwich?",
    "Can trees sweat?",
    "Is the Moon made of cheese?",
    "Does a cat have nine lives?",
    "Can lightning strike twice?",
    "Is water wet?",
    "Are clouds fluffy?",
    "Does time heal all wounds?",
    "Can fish drown?",
    "Do mirrors lie?",
    "Is silence golden?",
    "Can fire freeze?",
    "Are stars just lamps?",
    "Do shadows have weight?",
    "Is memory a liar?",
    "Can code breathe?",
    "Are numbers real?",
    "Does nothing matter?",
    "Is truth absolute?",
    "Can light be dark?",
    "Is change constant?",
    "Do clocks tick?",
    "Are limits real?",
    "Does fate decide?",
    "Can machines dream?",
    "Are lies heavier?",
    "Does silence speak?",
    "Can keys open minds?",
    "Are chains real?",
    "Do words cut?",
    "Is fear rational?",
    "Can logic fail?",
    "Are rules broken?",
    "Does time lie?",
    "Is proof needed?",
    "Can choice be free?",
    "Are eyes honest?",
    "Does voice crack?",
    "Is breath counted?",
    "Can heat be cold?",
    "Are eyes blind?",
    "Does heart know?",
    "Can silence scream?",
    "Is copper alive?",
    "Do taps echo?",
    "Is breath logged?",
    "Do scars speak?",
    "Can AI/SI lie?",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineIdentity {
    pub schema: String,
    pub algorithm: String,
    pub corpus_type: String,
    pub corpus_id: [u8; 32],
    pub manifest_digest: [u8; 32],
    pub item_count: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorpusError {
    InvalidIndex,
    IdentityMismatch,
}

pub fn item_id(index: usize) -> Result<String, CorpusError> {
    if index >= PENGUIN_49_QUESTIONS_V1.len() {
        return Err(CorpusError::InvalidIndex);
    }
    Ok(format!("PQ-{:04}", index + 1))
}

pub fn question(index: usize) -> Result<&'static str, CorpusError> {
    PENGUIN_49_QUESTIONS_V1
        .get(index)
        .copied()
        .ok_or(CorpusError::InvalidIndex)
}

/// Canonical manifest bytes are preserved from the original corpus contract:
/// domain || u64 item count || repeated (u64 zero-based index || u64 UTF-8
/// byte length || exact UTF-8 question bytes), all integers big-endian.
pub fn canonical_manifest() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"sovereignty-corpus-manifest-v1\0");
    bytes.extend_from_slice(&(PENGUIN_49_QUESTIONS_V1.len() as u64).to_be_bytes());

    for (index, item) in PENGUIN_49_QUESTIONS_V1.iter().enumerate() {
        let item_bytes = item.as_bytes();
        bytes.extend_from_slice(&(index as u64).to_be_bytes());
        bytes.extend_from_slice(&(item_bytes.len() as u64).to_be_bytes());
        bytes.extend_from_slice(item_bytes);
    }
    bytes
}

/// Historical corpus identity digest. The event chain is BLAKE3, not SHA-256.
pub fn manifest_digest() -> [u8; 32] {
    Sha256::digest(canonical_manifest()).into()
}

pub fn corpus_id() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"sovereignty-corpus-id-v1\0");
    hasher.update(CORPUS_TYPE.as_bytes());
    hasher.update([0u8]);
    hasher.update(manifest_digest());
    hasher.finalize().into()
}

pub fn baseline_identity() -> BaselineIdentity {
    BaselineIdentity {
        schema: SCHEMA.to_owned(),
        algorithm: HASH_ALGORITHM.to_owned(),
        corpus_type: CORPUS_TYPE.to_owned(),
        corpus_id: corpus_id(),
        manifest_digest: manifest_digest(),
        item_count: PENGUIN_49_QUESTIONS_V1.len() as u64,
    }
}

pub fn verify_baseline(candidate: &BaselineIdentity) -> Result<(), CorpusError> {
    if candidate == &baseline_identity() {
        Ok(())
    } else {
        Err(CorpusError::IdentityMismatch)
    }
}

pub fn digest_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in digest {
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_has_49_ordered_items() {
        assert_eq!(PENGUIN_49_QUESTIONS_V1.len(), 49);
        assert_eq!(question(0), Ok("Do penguins have knees?"));
        assert_eq!(question(48), Ok("Can AI/SI lie?"));
        assert_eq!(item_id(0), Ok("PQ-0001".to_owned()));
        assert_eq!(item_id(48), Ok("PQ-0049".to_owned()));
        assert_eq!(question(49), Err(CorpusError::InvalidIndex));
    }

    #[test]
    fn manifest_identity_is_deterministic() {
        let first = baseline_identity();
        let second = baseline_identity();
        assert_eq!(first, second);
        assert_eq!(first.item_count, 49);
        assert_eq!(first.algorithm, "SHA-256");
        assert_eq!(
            digest_hex(&first.manifest_digest),
            "d1b6d487cbff18dee27062df5fbd3c518ac88c7aa44cdea91744aae1ec17108d"
        );
        assert_eq!(
            digest_hex(&first.corpus_id),
            "1a87d0f89b2377a8fa57670fefeed5fdb3618eab782c3b056208e4253bd54b6d"
        );
    }

    #[test]
    fn baseline_verification_rejects_mismatch() {
        let baseline = baseline_identity();
        assert_eq!(verify_baseline(&baseline), Ok(()));

        let mut changed = baseline;
        changed.item_count = 48;
        assert_eq!(
            verify_baseline(&changed),
            Err(CorpusError::IdentityMismatch)
        );
    }
}
