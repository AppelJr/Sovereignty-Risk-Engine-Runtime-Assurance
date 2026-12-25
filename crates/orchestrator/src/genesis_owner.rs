//! Genesis adapter for verifying signed human-owner decision evidence.
use crate::genesis::{genesis_request_digest, valid_task_digest, GenesisTaskRef, ParallelRiskAssessment};
use crate::{LocalOrchestrator, Route};
use evidence_contract::SignatureVerifier;
use policy_engine::{
    RiskAssessmentContext, RiskAssessmentRequest, OwnerApproval, OwnerApprovalError,
    OwnerKeyRegistry, OwnerReplayGuard, RiskAssessmentEngine,
};
use principal::{Capability, CapabilityAction, Principal};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisOwnerApprovalError<E, K, R> {
    MalformedTask(&'static str),
    OwnerApproval(OwnerApprovalError<E, K, R>),
}

pub fn assess_genesis_task_with_owner_approval<V, K, R>(
    engine: &RiskAssessmentEngine,
    principal: &Principal,
    task: &GenesisTaskRef,
    approval: Option<&OwnerApproval>,
    verifier: &V,
    key_registry: &K,
    replay_guard: &R,
) -> Result<ParallelRiskAssessment, GenesisOwnerApprovalError<V::Error, K::Error, R::Error>>
where
    V: SignatureVerifier,
    K: OwnerKeyRegistry,
    R: OwnerReplayGuard,
{
    validate_task(principal, task).map_err(GenesisOwnerApprovalError::MalformedTask)?;

    let request = RiskAssessmentRequest {
        request_id: task.task_id.clone(),
        request_digest: genesis_request_digest(task),
        target_id: task.target.clone(),
        principal_id: task.requester_id.clone(),
        operation: Capability::new(CapabilityAction::Analyze, task.scope.clone()),
    };
    let context = RiskAssessmentContext {
        creator_id: task.creator_id.clone(),
        provenance: task.provenance.clone(),
    };
    let assessment = engine
        .assess_with_owner_approval(
            principal,
            &request,
            &context,
            approval,
            verifier,
            key_registry,
            replay_guard,
        )
        .map_err(GenesisOwnerApprovalError::OwnerApproval)?;
    let route = LocalOrchestrator::route(assessment.status);

    Ok(ParallelRiskAssessment {
        task_id: task.task_id.clone(),
        assessment,
        route,
    })
}

fn validate_task(principal: &Principal, task: &GenesisTaskRef) -> Result<(), &'static str> {
    if task.task_id.trim().is_empty()
        || task.requester_id.0.trim().is_empty()
        || task.intent.trim().is_empty()
        || task.target.trim().is_empty()
        || task.scope.trim().is_empty()
        || !valid_task_digest(&task.task_digest)
    {
        return Err("malformed Genesis task reference");
    }
    if task.creator_id.0.trim().is_empty() {
        return Err("creator identity required");
    }
    task.provenance.validate().map_err(|_| "invalid provenance record")?;
    if principal.id != task.requester_id {
        return Err("requester does not match authenticated principal");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::genesis_request_digest;
    use evidence_contract::{SignatureProof, SignaturePurpose};
    use policy_engine::OwnerDecision;
    use principal::{
        CreatorId, IdentityId, NetworkBoundary, PrincipalId, PrincipalType, Role, RuntimeVersion,
    };
    use provenance::{ArtifactDigest, EnvelopeDigest, ProcessRef, ProvenanceRecord, SourceRef};
    use std::cell::RefCell;
    use std::time::{SystemTime, UNIX_EPOCH};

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
                return Err("wrong signature purpose");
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
            Ok(authority_id.0 == "owner:root"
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
            id: PrincipalId("principal:operator".into()),
            principal_type: PrincipalType::Human,
            role: Role("operator".into()),
            runtime_version: RuntimeVersion("test".into()),
            capabilities: Vec::new(),
            network_boundary: NetworkBoundary::LocalOnly,
            governance_owner: IdentityId("owner:root".into()),
            audit_enabled: true,
        }
    }

    fn provenance() -> ProvenanceRecord {
        ProvenanceRecord {
            source_ref: SourceRef("repo://sovereignty/risk-engine@commit".into()),
            process_ref: ProcessRef("genesis/evaluate/v1".into()),
            artifact_digest: ArtifactDigest("b".repeat(64)),
            envelope_digest: EnvelopeDigest("a".repeat(64)),
        }
    }

    fn task() -> GenesisTaskRef {
        GenesisTaskRef {
            task_id: "genesis-owner-0001".into(),
            requester_id: PrincipalId("principal:operator".into()),
            creator_id: CreatorId("creator:artifact-author".into()),
            intent: "analyze repository".into(),
            target: "repo://Sovereignty-0ne/GitSovereign".into(),
            scope: "repository/read".into(),
            task_digest: "a".repeat(128),
            provenance: provenance(),
        }
    }

    fn approval(task: &GenesisTaskRef) -> OwnerApproval {
        let request = RiskAssessmentRequest {
            request_id: task.task_id.clone(),
            request_digest: genesis_request_digest(task),
            target_id: task.target.clone(),
            principal_id: task.requester_id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, task.scope.clone()),
        };
        let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        OwnerApproval {
            authority_id: IdentityId("owner:root".into()),
            principal_id: request.principal_id,
            request_id: request.request_id,
            request_digest: request.request_digest,
            target_id: request.target_id,
            decision_id: "decision:genesis-owner-0001".into(),
            policy_version: "parallel-12-test".into(),
            operation: "analyze".into(),
            scope: task.scope.clone(),
            decision: OwnerDecision::Accept,
            issued_at_epoch: issued,
            expires_at_epoch: issued + 60,
            nonce: "nonce:genesis-owner-0001".into(),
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
    fn signed_owner_accept_is_verified_evidence_handed_to_gate() {
        let task = task();
        let result = assess_genesis_task_with_owner_approval(
            &RiskAssessmentEngine::new("parallel-12-test"),
            &principal(),
            &task,
            Some(&approval(&task)),
            &TestVerifier,
            &TestOwnerKeyRegistry,
            &TestReplayGuard::default(),
        )
        .unwrap();
        assert_eq!(result.assessment.status, policy_engine::RiskAssessmentStatus::OwnerApprovalVerified);
        assert_eq!(result.route, Route::ContinueToGate);
        assert_eq!(result.assessment.request_digest, genesis_request_digest(&task));
        assert_eq!(result.assessment.owner_approval.unwrap().authority_id.0, "owner:root");
    }

    #[test]
    fn owner_approval_rejects_changed_task_intent() {
        let original = task();
        let signed = approval(&original);
        let mut changed = original;
        changed.intent = "different task intent".into();
        // Genesis recomputes its BLAKE3-512 envelope digest when intent changes.
        changed.task_digest = "c".repeat(128);
        let result = assess_genesis_task_with_owner_approval(
            &RiskAssessmentEngine::new("parallel-12-test"),
            &principal(),
            &changed,
            Some(&signed),
            &TestVerifier,
            &TestOwnerKeyRegistry,
            &TestReplayGuard::default(),
        );
        assert!(matches!(
            result,
            Err(GenesisOwnerApprovalError::OwnerApproval(OwnerApprovalError::RequestMismatch))
        ));
    }
}
