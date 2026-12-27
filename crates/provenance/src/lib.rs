//! Source/process provenance metadata.
//!
//! Provenance is descriptive evidence only. It is not an identity, signature,
//! authorization decision, or proof that a referenced source is trustworthy.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDigest(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeDigest(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceRecord {
    pub source_ref: SourceRef,
    pub process_ref: ProcessRef,
    pub artifact_digest: ArtifactDigest,
    pub envelope_digest: EnvelopeDigest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    MissingSourceRef,
    MissingProcessRef,
    InvalidArtifactDigest,
    InvalidEnvelopeDigest,
}

impl ProvenanceRecord {
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        if self.source_ref.0.trim().is_empty() {
            return Err(ProvenanceError::MissingSourceRef);
        }
        if self.process_ref.0.trim().is_empty() {
            return Err(ProvenanceError::MissingProcessRef);
        }
        if !is_sha256_hex(&self.artifact_digest.0) {
            return Err(ProvenanceError::InvalidArtifactDigest);
        }
        if !is_sha256_hex(&self.envelope_digest.0) {
            return Err(ProvenanceError::InvalidEnvelopeDigest);
        }
        Ok(())
    }
}

/// This validator checks SHA-256-shaped fields only. It does not recompute
/// digests, claim BLAKE3, or verify signatures/source authenticity.
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_record() -> ProvenanceRecord {
        ProvenanceRecord {
            source_ref: SourceRef("repo://example/project@commit".into()),
            process_ref: ProcessRef("genesis/evaluate/v1".into()),
            artifact_digest: ArtifactDigest("a".repeat(64)),
            envelope_digest: EnvelopeDigest("b".repeat(64)),
        }
    }

    #[test]
    fn valid_source_process_and_digests_are_preserved() {
        let record = valid_record();
        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.source_ref.0, "repo://example/project@commit");
        assert_eq!(record.process_ref.0, "genesis/evaluate/v1");
    }

    #[test]
    fn missing_source_is_rejected() {
        let mut record = valid_record();
        record.source_ref = SourceRef(" ".into());
        assert_eq!(record.validate(), Err(ProvenanceError::MissingSourceRef));
    }

    #[test]
    fn missing_process_is_rejected() {
        let mut record = valid_record();
        record.process_ref = ProcessRef(String::new());
        assert_eq!(record.validate(), Err(ProvenanceError::MissingProcessRef));
    }

    #[test]
    fn malformed_artifact_digest_is_rejected() {
        let mut record = valid_record();
        record.artifact_digest = ArtifactDigest("not-a-digest".into());
        assert_eq!(record.validate(), Err(ProvenanceError::InvalidArtifactDigest));
    }

    #[test]
    fn malformed_envelope_digest_is_rejected() {
        let mut record = valid_record();
        record.envelope_digest = EnvelopeDigest("g".repeat(64));
        assert_eq!(record.validate(), Err(ProvenanceError::InvalidEnvelopeDigest));
    }
}
