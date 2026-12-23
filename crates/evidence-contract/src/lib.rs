//! Typed SCAR attribution contract.
//!
//! Evidence creator, authorization authority, and provenance are independent
//! claims. The creator signature and authorization signature are domain-separated
//! and verified independently. This crate deliberately provides no permissive
//! or default cryptographic verifier.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePurpose {
    EvidenceCreation,
    AuthorizationDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureProof {
    pub key_id: String,
    pub algorithm: String,
    pub signature: String,
    pub purpose: SignaturePurpose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceIdentity {
    /// Role-specific identity that created/recorded this evidence.
    pub creator_id: String,
    pub principal_type: String,
    pub signature_proof: SignatureProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationOutcome {
    Allow,
    Deny,
    AllowWithApproval,
    RequireConfirmation,
}

impl AuthorizationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
            Self::AllowWithApproval => "ALLOW_WITH_APPROVAL",
            Self::RequireConfirmation => "REQUIRE_CONFIRMATION",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationAttribution {
    /// Role-specific identity that issued the policy decision.
    pub authority_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub policy_version: String,
    pub operation: String,
    pub scope: String,
    pub outcome: AuthorizationOutcome,
    pub lease_id: Option<String>,
    pub signature_proof: SignatureProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceProvenance {
    /// Originating source and the process that transformed/observed it.
    pub source_id: String,
    pub source_type: String,
    pub source_version: String,
    pub process_id: String,
    pub process_version: String,
    pub input_digest: String,
    pub output_digest: String,
    pub environment_digest: String,
    pub run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEnvelope {
    pub schema_version: String,
    pub event_id: String,
    pub payload_digest: String,
    pub identity: EvidenceIdentity,
    pub authorization: AuthorizationAttribution,
    pub provenance: EvidenceProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceValidationError {
    MissingField(&'static str),
    CollapsedCreatorAndAuthority,
    ReusedSigningKey,
    ReusedSignature,
    WrongCreatorSignaturePurpose,
    WrongAuthorizationSignaturePurpose,
}

impl EvidenceEnvelope {
    /// Validate structural separation. This does not perform cryptographic checks.
    pub fn validate(&self) -> Result<(), EvidenceValidationError> {
        for (name, value) in [
            ("schema_version", self.schema_version.as_str()),
            ("event_id", self.event_id.as_str()),
            ("payload_digest", self.payload_digest.as_str()),
            ("identity.creator_id", self.identity.creator_id.as_str()),
            ("identity.principal_type", self.identity.principal_type.as_str()),
            ("identity.signature_proof.key_id", self.identity.signature_proof.key_id.as_str()),
            ("identity.signature_proof.algorithm", self.identity.signature_proof.algorithm.as_str()),
            ("identity.signature_proof.signature", self.identity.signature_proof.signature.as_str()),
            ("authorization.authority_id", self.authorization.authority_id.as_str()),
            ("authorization.decision_id", self.authorization.decision_id.as_str()),
            ("authorization.policy_id", self.authorization.policy_id.as_str()),
            ("authorization.policy_version", self.authorization.policy_version.as_str()),
            ("authorization.operation", self.authorization.operation.as_str()),
            ("authorization.scope", self.authorization.scope.as_str()),
            ("authorization.signature_proof.key_id", self.authorization.signature_proof.key_id.as_str()),
            ("authorization.signature_proof.algorithm", self.authorization.signature_proof.algorithm.as_str()),
            ("authorization.signature_proof.signature", self.authorization.signature_proof.signature.as_str()),
            ("provenance.source_id", self.provenance.source_id.as_str()),
            ("provenance.source_type", self.provenance.source_type.as_str()),
            ("provenance.source_version", self.provenance.source_version.as_str()),
            ("provenance.process_id", self.provenance.process_id.as_str()),
            ("provenance.process_version", self.provenance.process_version.as_str()),
            ("provenance.input_digest", self.provenance.input_digest.as_str()),
            ("provenance.output_digest", self.provenance.output_digest.as_str()),
            ("provenance.environment_digest", self.provenance.environment_digest.as_str()),
            ("provenance.run_id", self.provenance.run_id.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(EvidenceValidationError::MissingField(name));
            }
        }

        if self.identity.creator_id == self.authorization.authority_id {
            return Err(EvidenceValidationError::CollapsedCreatorAndAuthority);
        }
        if self.identity.signature_proof.key_id == self.authorization.signature_proof.key_id {
            return Err(EvidenceValidationError::ReusedSigningKey);
        }
        if self.identity.signature_proof.signature == self.authorization.signature_proof.signature {
            return Err(EvidenceValidationError::ReusedSignature);
        }
        if self.identity.signature_proof.purpose != SignaturePurpose::EvidenceCreation {
            return Err(EvidenceValidationError::WrongCreatorSignaturePurpose);
        }
        if self.authorization.signature_proof.purpose != SignaturePurpose::AuthorizationDecision {
            return Err(EvidenceValidationError::WrongAuthorizationSignaturePurpose);
        }
        Ok(())
    }

    /// Verify each role's signature over a different, domain-separated message.
    pub fn verify_signatures<V: SignatureVerifier>(
        &self,
        verifier: &V,
    ) -> Result<(), SignatureVerificationError<V::Error>> {
        self.validate().map_err(SignatureVerificationError::Structure)?;
        verifier
            .verify(
                SignaturePurpose::EvidenceCreation,
                &self.identity.signature_proof,
                &self.creator_signing_message(),
            )
            .map_err(SignatureVerificationError::Creator)?;
        verifier
            .verify(
                SignaturePurpose::AuthorizationDecision,
                &self.authorization.signature_proof,
                &self.authorization_signing_message(),
            )
            .map_err(SignatureVerificationError::Authorization)?;
        Ok(())
    }

    /// Length-prefixed fields prevent delimiter ambiguity in signed messages.
    pub fn creator_signing_message(&self) -> Vec<u8> {
        frame(&[
            "SOVEREIGNTY-SCAR-CREATOR-V1",
            &self.event_id,
            &self.payload_digest,
            &self.identity.creator_id,
        ])
    }

    pub fn authorization_signing_message(&self) -> Vec<u8> {
        frame(&[
            "SOVEREIGNTY-SCAR-AUTHORIZATION-V1",
            &self.event_id,
            &self.authorization.decision_id,
            &self.authorization.authority_id,
            &self.authorization.policy_id,
            &self.authorization.policy_version,
            &self.authorization.operation,
            &self.authorization.scope,
            self.authorization.outcome.as_str(),
            self.authorization.lease_id.as_deref().unwrap_or(""),
        ])
    }
}

fn frame(parts: &[&str]) -> Vec<u8> {
    let mut output = Vec::new();
    for part in parts {
        let bytes = part.as_bytes();
        output.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        output.extend_from_slice(bytes);
    }
    output
}

pub trait SignatureVerifier {
    type Error;

    fn verify(
        &self,
        purpose: SignaturePurpose,
        proof: &SignatureProof,
        message: &[u8],
    ) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureVerificationError<E> {
    Structure(EvidenceValidationError),
    Creator(E),
    Authorization(E),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EvidenceEnvelope {
        EvidenceEnvelope {
            schema_version: "1.2.0".into(),
            event_id: "event-001".into(),
            payload_digest: "sha256:payload".into(),
            identity: EvidenceIdentity {
                creator_id: "service:devassist420:evidence-creator".into(),
                principal_type: "service".into(),
                signature_proof: SignatureProof {
                    key_id: "creator-key-01".into(),
                    algorithm: "Ed25519".into(),
                    signature: "creator-signature".into(),
                    purpose: SignaturePurpose::EvidenceCreation,
                },
            },
            authorization: AuthorizationAttribution {
                authority_id: "gateone:policy-authority".into(),
                decision_id: "decision-001".into(),
                policy_id: "policy:rfc-0023".into(),
                policy_version: "1.0.0".into(),
                operation: "repository.read".into(),
                scope: "repo:owner/name".into(),
                outcome: AuthorizationOutcome::Allow,
                lease_id: Some("lease-001".into()),
                signature_proof: SignatureProof {
                    key_id: "authority-key-01".into(),
                    algorithm: "Ed25519".into(),
                    signature: "authorization-signature".into(),
                    purpose: SignaturePurpose::AuthorizationDecision,
                },
            },
            provenance: EvidenceProvenance {
                source_id: "github:owner/name@commit".into(),
                source_type: "git_repository".into(),
                source_version: "commit:abc123".into(),
                process_id: "gitsovereign.inspect".into(),
                process_version: "2.1.0".into(),
                input_digest: "sha256:input".into(),
                output_digest: "sha256:output".into(),
                environment_digest: "sha256:environment".into(),
                run_id: "run-001".into(),
            },
        }
    }

    struct RecordingVerifier;
    impl SignatureVerifier for RecordingVerifier {
        type Error = &'static str;
        fn verify(
            &self,
            purpose: SignaturePurpose,
            proof: &SignatureProof,
            message: &[u8],
        ) -> Result<(), Self::Error> {
            if message.is_empty() || proof.signature.is_empty() {
                return Err("empty signed message or signature");
            }
            match purpose {
                SignaturePurpose::EvidenceCreation if proof.key_id == "creator-key-01" => Ok(()),
                SignaturePurpose::AuthorizationDecision if proof.key_id == "authority-key-01" => Ok(()),
                _ => Err("signature role/key mismatch"),
            }
        }
    }

    #[test]
    fn accepts_three_separate_attribution_planes() {
        assert_eq!(sample().validate(), Ok(()));
    }

    #[test]
    fn rejects_creator_authority_collapse() {
        let mut value = sample();
        value.authorization.authority_id = value.identity.creator_id.clone();
        assert_eq!(value.validate(), Err(EvidenceValidationError::CollapsedCreatorAndAuthority));
    }

    #[test]
    fn rejects_reused_signing_key() {
        let mut value = sample();
        value.authorization.signature_proof.key_id = value.identity.signature_proof.key_id.clone();
        assert_eq!(value.validate(), Err(EvidenceValidationError::ReusedSigningKey));
    }

    #[test]
    fn rejects_reused_signature() {
        let mut value = sample();
        value.authorization.signature_proof.signature = value.identity.signature_proof.signature.clone();
        assert_eq!(value.validate(), Err(EvidenceValidationError::ReusedSignature));
    }

    #[test]
    fn rejects_signature_purpose_confusion() {
        let mut value = sample();
        value.identity.signature_proof.purpose = SignaturePurpose::AuthorizationDecision;
        assert_eq!(value.validate(), Err(EvidenceValidationError::WrongCreatorSignaturePurpose));
    }

    #[test]
    fn verifies_creator_and_authorization_independently() {
        assert_eq!(sample().verify_signatures(&RecordingVerifier), Ok(()));
    }

    #[test]
    fn provenance_is_required() {
        let mut value = sample();
        value.provenance.process_id.clear();
        assert_eq!(value.validate(), Err(EvidenceValidationError::MissingField("provenance.process_id")));
    }

    #[test]
    fn role_messages_are_domain_separated() {
        let value = sample();
        assert_ne!(value.creator_signing_message(), value.authorization_signing_message());
    }
}
