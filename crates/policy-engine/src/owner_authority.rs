use crate::{RiskAssessmentContextError, RiskAssessmentEvidence, RiskAssessmentRequest, RiskAssessmentStatus, RiskAssessmentEngine};
use evidence_contract::{SignatureProof, SignaturePurpose, SignatureVerifier};
use principal::{IdentityId, Principal, PrincipalId};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerDecision {
    Accept,
    Deny,
}

impl OwnerDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPT",
            Self::Deny => "DENY",
        }
    }
}

/// A one-operation, one-principal, one-request owner decision evidence record.
/// Signatures are verified here, but this crate does not issue the final
/// GateOne authorization decision or grant execution capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerApproval {
    pub authority_id: IdentityId,
    pub principal_id: PrincipalId,
    pub request_id: String,
    pub request_digest: String,
    pub target_id: String,
    pub decision_id: String,
    pub policy_version: String,
    pub operation: String,
    pub scope: String,
    pub decision: OwnerDecision,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub nonce: String,
    pub primary_signature: SignatureProof,
    pub companion_signature: SignatureProof,
}

impl OwnerApproval {
    pub fn signing_message(&self) -> Vec<u8> {
        let issued_at = self.issued_at_epoch.to_string();
        let expires_at = self.expires_at_epoch.to_string();
        frame(&[
            "SOVEREIGNTY-OWNER-APPROVAL-V1",
            &self.authority_id.0,
            &self.principal_id.0,
            &self.request_id,
            &self.request_digest,
            &self.target_id,
            &self.decision_id,
            &self.policy_version,
            &self.operation,
            &self.scope,
            self.decision.as_str(),
            &issued_at,
            &expires_at,
            &self.nonce,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerApprovalEvidence {
    pub authority_id: IdentityId,
    pub decision: OwnerDecision,
    pub decision_id: String,
    pub request_digest: String,
    pub target_id: String,
    pub policy_version: String,
    pub primary_key_id: String,
    pub companion_key_id: String,
    pub expires_at_epoch: u64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerApprovalError<E, K, R> {
    Context(RiskAssessmentContextError),
    Malformed(&'static str),
    OwnerMismatch,
    PrincipalMismatch,
    RequestMismatch,
    TargetMismatch,
    PolicyVersionMismatch,
    OperationMismatch,
    NotYetValid,
    Expired,
    PrimarySignature(E),
    CompanionSignature(E),
    OwnerKeyRegistry(K),
    UntrustedOwnerKey,
    ReplayStore(R),
    ReplayDetected,
}

/// Production implementations must use durable, atomic, owner-scoped nonce
/// consumption. An in-memory implementation is suitable only for tests.
pub trait OwnerKeyRegistry {
    type Error;

    fn is_active_owner_key(
        &self,
        authority_id: &IdentityId,
        key_id: &str,
        algorithm: &str,
        now_epoch: u64,
    ) -> Result<bool, Self::Error>;
}

pub trait OwnerReplayGuard {
    type Error;

    fn consume_once(
        &self,
        authority_id: &IdentityId,
        nonce: &str,
        decision_id: &str,
    ) -> Result<bool, Self::Error>;
}

impl RiskAssessmentEngine {
    /// Verify and attach signed human-owner ACCEPT/DENY evidence to an exact
    /// pending or capability-mismatch request. This does not grant execution.
    /// Both ML-DSA-87 and Ed25519 proofs are mandatory.
    pub fn assess_with_owner_approval<V, K, R>(
        &self,
        principal: &Principal,
        request: &RiskAssessmentRequest,
        context: &crate::RiskAssessmentContext,
        approval: Option<&OwnerApproval>,
        verifier: &V,
        key_registry: &K,
        replay_guard: &R,
    ) -> Result<RiskAssessmentEvidence, OwnerApprovalError<V::Error, K::Error, R::Error>>
    where
        V: SignatureVerifier,
        K: OwnerKeyRegistry,
        R: OwnerReplayGuard,
    {
        let mut evidence = self
            .assess(principal, request, context)
            .map_err(OwnerApprovalError::Context)?;

        let Some(approval) = approval else {
            return Ok(evidence);
        };

        let eligible = evidence.status == RiskAssessmentStatus::HumanApprovalRequired
            || (evidence.status == RiskAssessmentStatus::RiskFlag
                && evidence.rule == "capability-or-scope-mismatch");
        if !eligible {
            return Ok(evidence);
        }

        if !principal.audit_enabled || principal.id != request.principal_id {
            return Ok(evidence);
        }
        if approval.authority_id != principal.governance_owner {
            return Err(OwnerApprovalError::OwnerMismatch);
        }
        if approval.principal_id != principal.id {
            return Err(OwnerApprovalError::PrincipalMismatch);
        }
        if approval.request_id != request.request_id {
            return Err(OwnerApprovalError::RequestMismatch);
        }
        if approval.request_digest != request.request_digest {
            return Err(OwnerApprovalError::RequestMismatch);
        }
        if approval.target_id != request.target_id {
            return Err(OwnerApprovalError::TargetMismatch);
        }
        if approval.policy_version != evidence.policy_version {
            return Err(OwnerApprovalError::PolicyVersionMismatch);
        }
        let expected_operation = capability_action_name(&request.operation.action);
        if approval.operation != expected_operation
            || approval.scope != request.operation.scope.0
        {
            return Err(OwnerApprovalError::OperationMismatch);
        }
        if approval.decision_id.trim().is_empty()
            || approval.request_id.trim().is_empty()
            || approval.scope.trim().is_empty()
            || approval.nonce.trim().is_empty()
        {
            return Err(OwnerApprovalError::Malformed("required owner approval field is empty"));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if approval.issued_at_epoch > now {
            return Err(OwnerApprovalError::NotYetValid);
        }
        if approval.expires_at_epoch <= now
            || approval.expires_at_epoch <= approval.issued_at_epoch
        {
            return Err(OwnerApprovalError::Expired);
        }

        validate_proof(&approval.primary_signature, "ML-DSA-87")?;
        validate_proof(&approval.companion_signature, "Ed25519")?;
        if approval.primary_signature.key_id == approval.companion_signature.key_id
            || approval.primary_signature.signature == approval.companion_signature.signature
        {
            return Err(OwnerApprovalError::Malformed("PQC and companion proofs must be distinct"));
        }

        for proof in [&approval.primary_signature, &approval.companion_signature] {
            let trusted = key_registry
                .is_active_owner_key(&approval.authority_id, &proof.key_id, &proof.algorithm, now)
                .map_err(OwnerApprovalError::OwnerKeyRegistry)?;
            if !trusted {
                return Err(OwnerApprovalError::UntrustedOwnerKey);
            }
        }

        let message = approval.signing_message();
        verifier
            .verify(
                SignaturePurpose::AuthorizationDecision,
                &approval.primary_signature,
                &message,
            )
            .map_err(OwnerApprovalError::PrimarySignature)?;
        verifier
            .verify(
                SignaturePurpose::AuthorizationDecision,
                &approval.companion_signature,
                &message,
            )
            .map_err(OwnerApprovalError::CompanionSignature)?;

        let consumed = replay_guard
            .consume_once(&approval.authority_id, &approval.nonce, &approval.decision_id)
            .map_err(OwnerApprovalError::ReplayStore)?;
        if !consumed {
            return Err(OwnerApprovalError::ReplayDetected);
        }

        evidence.status = match approval.decision {
            OwnerDecision::Accept => RiskAssessmentStatus::OwnerApprovalVerified,
            OwnerDecision::Deny => RiskAssessmentStatus::OwnerDenied,
        };
        evidence.rule = match approval.decision {
            OwnerDecision::Accept => "owner-approval-evidence-verified-accept",
            OwnerDecision::Deny => "owner-approval-evidence-verified-deny",
        }
        .to_string();
        evidence.owner_approval = Some(OwnerApprovalEvidence {
            authority_id: approval.authority_id.clone(),
            decision: approval.decision,
            decision_id: approval.decision_id.clone(),
            request_digest: approval.request_digest.clone(),
            target_id: approval.target_id.clone(),
            policy_version: approval.policy_version.clone(),
            primary_key_id: approval.primary_signature.key_id.clone(),
            companion_key_id: approval.companion_signature.key_id.clone(),
            expires_at_epoch: approval.expires_at_epoch,
            nonce: approval.nonce.clone(),
        });
        Ok(evidence)
    }
}

fn validate_proof<E, K, R>(
    proof: &SignatureProof,
    expected_algorithm: &'static str,
) -> Result<(), OwnerApprovalError<E, K, R>> {
    if proof.algorithm != expected_algorithm {
        return Err(OwnerApprovalError::Malformed("unexpected signature algorithm"));
    }
    if proof.purpose != SignaturePurpose::AuthorizationDecision {
        return Err(OwnerApprovalError::Malformed("owner proof has wrong signature purpose"));
    }
    if proof.key_id.trim().is_empty() || proof.signature.trim().is_empty() {
        return Err(OwnerApprovalError::Malformed("owner signature proof is incomplete"));
    }
    Ok(())
}

fn capability_action_name(action: &principal::CapabilityAction) -> &'static str {
    match action {
        principal::CapabilityAction::ObserveEvidence => "observe_evidence",
        principal::CapabilityAction::Analyze => "analyze",
        principal::CapabilityAction::GenerateOutput => "generate_output",
        principal::CapabilityAction::Verify => "verify",
        principal::CapabilityAction::Report => "report",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RiskAssessmentContext;
    use principal::{
        Capability, CapabilityAction, CreatorId, NetworkBoundary, PrincipalType, Role, RuntimeVersion,
    };
    use provenance::{ArtifactDigest, EnvelopeDigest, ProcessRef, ProvenanceRecord, SourceRef};
    use std::cell::RefCell;

    struct TestVerifier;
    impl SignatureVerifier for TestVerifier {
        type Error = &'static str;
        fn verify(
            &self,
            purpose: SignaturePurpose,
            proof: &SignatureProof,
            message: &[u8],
        ) -> Result<(), Self::Error> {
            if purpose != SignaturePurpose::AuthorizationDecision || message.is_empty() {
                return Err("wrong purpose or empty message");
            }
            if proof.signature != format!("signed:{}", proof.key_id) {
                return Err("signature mismatch");
            }
            Ok(())
        }
    }

    struct TestOwnerKeyRegistry;
    impl OwnerKeyRegistry for TestOwnerKeyRegistry {
        type Error = &'static str;
        fn is_active_owner_key(
            &self,
            authority_id: &IdentityId,
            key_id: &str,
            algorithm: &str,
            _now_epoch: u64,
        ) -> Result<bool, Self::Error> {
            Ok(authority_id.0 == "human-owner:root"
                && ((key_id == "owner-mldsa87-key" && algorithm == "ML-DSA-87")
                    || (key_id == "owner-ed25519-key" && algorithm == "Ed25519")))
        }
    }

    #[derive(Default)]
    struct TestReplayGuard(RefCell<Vec<String>>);
    impl OwnerReplayGuard for TestReplayGuard {
        type Error = &'static str;
        fn consume_once(
            &self,
            _authority_id: &IdentityId,
            nonce: &str,
            _decision_id: &str,
        ) -> Result<bool, Self::Error> {
            let mut used = self.0.borrow_mut();
            if used.iter().any(|value| value == nonce) {
                return Ok(false);
            }
            used.push(nonce.to_string());
            Ok(true)
        }
    }

    fn principal() -> Principal {
        Principal {
            id: PrincipalId("model:analysis".into()),
            principal_type: PrincipalType::AiModel,
            role: Role("analysis".into()),
            runtime_version: RuntimeVersion("1".into()),
            capabilities: vec![Capability::new(CapabilityAction::Analyze, "workspace/a")],
            network_boundary: NetworkBoundary::AuthorizedExternal,
            governance_owner: IdentityId("human-owner:root".into()),
            audit_enabled: true,
        }
    }

    fn context() -> RiskAssessmentContext {
        RiskAssessmentContext {
            creator_id: CreatorId("creator:session".into()),
            provenance: ProvenanceRecord {
                source_ref: SourceRef("source:owner-request".into()),
                process_ref: ProcessRef("devassist420:request".into()),
                artifact_digest: ArtifactDigest("a".repeat(64)),
                envelope_digest: EnvelopeDigest("b".repeat(64)),
            },
        }
    }

    fn approval(request: &RiskAssessmentRequest, decision: OwnerDecision) -> OwnerApproval {
        let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        OwnerApproval {
            authority_id: IdentityId("human-owner:root".into()),
            principal_id: request.principal_id.clone(),
            request_id: request.request_id.clone(),
            request_digest: request.request_digest.clone(),
            target_id: request.target_id.clone(),
            decision_id: "owner-decision-0001".into(),
            policy_version: "1.1".into(),
            operation: capability_action_name(&request.operation.action).into(),
            scope: request.operation.scope.0.clone(),
            decision,
            issued_at_epoch: issued,
            expires_at_epoch: issued + 60,
            nonce: "nonce-00000000000000000001".into(),
            primary_signature: SignatureProof {
                key_id: "owner-mldsa87-key".into(),
                algorithm: "ML-DSA-87".into(),
                signature: "signed:owner-mldsa87-key".into(),
                purpose: SignaturePurpose::AuthorizationDecision,
            },
            companion_signature: SignatureProof {
                key_id: "owner-ed25519-key".into(),
                algorithm: "Ed25519".into(),
                signature: "signed:owner-ed25519-key".into(),
                purpose: SignaturePurpose::AuthorizationDecision,
            },
        }
    }

    #[test]
    fn owner_accept_is_evidence_not_final_authorization() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-0001".into(),
            request_digest: format!("blake3:{}", "a".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let result = RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
            &principal, &request, &context(), Some(&approval(&request, OwnerDecision::Accept)),
            &TestVerifier, &TestOwnerKeyRegistry, &TestReplayGuard::default(),
        ).unwrap();
        assert_eq!(result.status, RiskAssessmentStatus::OwnerApprovalVerified);
        assert_eq!(result.rule, "owner-approval-evidence-verified-accept");
        let proof = result.owner_approval.unwrap();
        assert_eq!(proof.authority_id.0, "human-owner:root");
        assert_eq!(proof.primary_key_id, "owner-mldsa87-key");
        assert_eq!(proof.companion_key_id, "owner-ed25519-key");
    }

    #[test]
    fn owner_deny_is_preserved_as_evidence() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-0002".into(),
            request_digest: format!("blake3:{}", "b".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let result = RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
            &principal, &request, &context(), Some(&approval(&request, OwnerDecision::Deny)),
            &TestVerifier, &TestOwnerKeyRegistry, &TestReplayGuard::default(),
        ).unwrap();
        assert_eq!(result.status, RiskAssessmentStatus::OwnerDenied);
        assert_eq!(result.rule, "owner-approval-evidence-verified-deny");
    }

    #[test]
    fn replayed_owner_nonce_is_rejected() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-0003".into(),
            request_digest: format!("blake3:{}", "c".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let signed = approval(&request, OwnerDecision::Accept);
        let guard = TestReplayGuard::default();
        let engine = RiskAssessmentEngine::new("1.1");
        engine.assess_with_owner_approval(&principal, &request, &context(), Some(&signed), &TestVerifier, &TestOwnerKeyRegistry, &guard).unwrap();
        assert_eq!(
            engine.assess_with_owner_approval(&principal, &request, &context(), Some(&signed), &TestVerifier, &TestOwnerKeyRegistry, &guard),
            Err(OwnerApprovalError::ReplayDetected)
        );
    }

    #[test]
    fn owner_cannot_authorize_another_owners_principal() {
        let mut principal = principal();
        principal.governance_owner = IdentityId("different-owner".into());
        let request = RiskAssessmentRequest {
            request_id: "request-0004".into(),
            request_digest: format!("blake3:{}", "d".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
                &principal, &request, &context(), Some(&approval(&request, OwnerDecision::Accept)),
                &TestVerifier, &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::OwnerMismatch)
        );
    }

    #[test]
    fn owner_approval_cannot_override_audit_required_risk_flag() {
        let mut principal = principal();
        principal.audit_enabled = false;
        let request = RiskAssessmentRequest {
            request_id: "request-0005".into(),
            request_digest: format!("blake3:{}", "e".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let result = RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
            &principal, &request, &context(), Some(&approval(&request, OwnerDecision::Accept)),
            &TestVerifier, &TestOwnerKeyRegistry, &TestReplayGuard::default(),
        ).unwrap();
        assert_eq!(result.status, RiskAssessmentStatus::RiskFlag);
        assert_eq!(result.rule, "audit-required");
        assert!(result.owner_approval.is_none());
    }

    #[test]
    fn policy_version_mismatch_is_rejected() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-policy-version".into(),
            request_digest: format!("blake3:{}", "1".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let signed = approval(&request, OwnerDecision::Accept);
        assert_eq!(
            RiskAssessmentEngine::new("1.2").assess_with_owner_approval(
                &principal, &request, &context(), Some(&signed), &TestVerifier,
                &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::PolicyVersionMismatch)
        );
    }

    #[test]
    fn unregistered_owner_key_is_rejected() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-unregistered-key".into(),
            request_digest: format!("blake3:{}", "2".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let mut signed = approval(&request, OwnerDecision::Accept);
        signed.primary_signature.key_id = "unregistered-key".into();
        signed.primary_signature.signature = "signed:unregistered-key".into();
        assert_eq!(
            RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
                &principal, &request, &context(), Some(&signed), &TestVerifier,
                &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::UntrustedOwnerKey)
        );
    }

    #[test]
    fn expired_owner_approval_is_rejected() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-expired".into(),
            request_digest: format!("blake3:{}", "3".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let mut signed = approval(&request, OwnerDecision::Accept);
        signed.expires_at_epoch = signed.issued_at_epoch;
        assert_eq!(
            RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
                &principal, &request, &context(), Some(&signed), &TestVerifier,
                &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::Expired)
        );
    }

    #[test]
    fn owner_approval_cannot_change_the_task_target() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-target-binding".into(),
            request_digest: format!("blake3:{}", "4".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let mut signed = approval(&request, OwnerDecision::Accept);
        signed.target_id = "workspace/b".into();
        assert_eq!(
            RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
                &principal, &request, &context(), Some(&signed), &TestVerifier,
                &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::TargetMismatch)
        );
    }

    #[test]
    fn owner_cannot_expand_scope() {
        let principal = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-0006".into(),
            request_digest: format!("blake3:{}", "f".repeat(128)),
            target_id: "workspace/a".into(),
            principal_id: principal.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/a"),
        };
        let mut signed = approval(&request, OwnerDecision::Accept);
        signed.scope = "workspace/*".into();
        assert_eq!(
            RiskAssessmentEngine::new("1.1").assess_with_owner_approval(
                &principal, &request, &context(), Some(&signed), &TestVerifier, &TestOwnerKeyRegistry, &TestReplayGuard::default(),
            ),
            Err(OwnerApprovalError::OperationMismatch)
        );
    }
}
