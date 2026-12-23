//! Genesis adapter for explicit, signed human-owner authorization.
use crate::genesis::{genesis_request_digest, GenesisTaskRef, ParallelRiskDecision};
use crate::{LocalOrchestrator, Route};
use evidence_contract::SignatureVerifier;
use policy_engine::{
    AuthorizationContext, AuthorizationRequest, OwnerApproval, OwnerApprovalError,
    OwnerKeyRegistry, OwnerReplayGuard, PolicyEngine,
};
use principal::{Capability, CapabilityAction, Principal};
use provenance::ProvenanceRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisOwnerApprovalError<E, K, R> {
    MalformedTask(&'static str),
    OwnerApproval(OwnerApprovalError<E, K, R>),
}

pub fn evaluate_genesis_task_with_owner_approval<V, K, R>(
    engine: &PolicyEngine,
    principal: &Principal,
    task: &GenesisTaskRef,
    approval: Option<&OwnerApproval>,
    verifier: &V,
    key_registry: &K,
    replay_guard: &R,
) -> Result<ParallelRiskDecision, GenesisOwnerApprovalError<V::Error, K::Error, R::Error>>
where
    V: SignatureVerifier,
    K: OwnerKeyRegistry,
    R: OwnerReplayGuard,
{
    validate_task(principal, task).map_err(GenesisOwnerApprovalError::MalformedTask)?;

    let request = AuthorizationRequest {
        request_id: task.task_id.clone(),
        request_digest: genesis_request_digest(task),
        principal_id: task.requester_id.clone(),
        operation: Capability::new(CapabilityAction::Analyze, task.scope.clone()),
    };
    let context = AuthorizationContext {
        creator_id: task.creator_id.clone(),
        provenance: task.provenance.clone(),
    };
    let evidence = engine
        .authorize_with_owner_approval(
            principal,
            &request,
            &context,
            approval,
            verifier,
            key_registry,
            replay_guard,
        )
        .map_err(GenesisOwnerApprovalError::OwnerApproval)?;
    let route = LocalOrchestrator::route(evidence.decision);

    Ok(ParallelRiskDecision {
        task_id: task.task_id.clone(),
        evidence,
        route,
    })
}

fn validate_task(principal: &Principal, task: &GenesisTaskRef) -> Result<(), &'static str> {
    if task.task_id.trim().is_empty()
        || task.requester_id.0.trim().is_empty()
        || task.intent.trim().is_empty()
        || task.scope.trim().is_empty()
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
    use policy_engine::{OwnerDecision, OwnerReplayGuard};
    use principal::{
        Capability, CapabilityAction, CreatorId, IdentityId, NetworkBoundary, PrincipalId,
        PrincipalType, Role, RuntimeVersion,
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
            scope: "repository/read".into(),
            provenance: provenance(),
        }
    }

    fn approval(task: &GenesisTaskRef) -> OwnerApproval {
        let request = AuthorizationRequest {
            request_id: task.task_id.clone(),
            request_digest: genesis_request_digest(task),
            principal_id: task.requester_id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, task.scope.clone()),
        };
        let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        OwnerApproval {
            authority_id: IdentityId("owner:root".into()),
            principal_id: request.principal_id,
            request_id: request.request_id,
            request_digest: request.request_digest,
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
    fn signed_owner_accept_is_connected_to_genesis_dispatch() {
        let task = task();
        let result = evaluate_genesis_task_with_owner_approval(
            &PolicyEngine::new("parallel-12-test"),
            &principal(),
            &task,
            Some(&approval(&task)),
            &TestVerifier,
            &TestOwnerKeyRegistry,
            &TestReplayGuard::default(),
        )
        .unwrap();
        assert_eq!(result.evidence.decision, policy_engine::AuthorizationDecision::Allowed);
        assert_eq!(result.route, Route::Dispatch);
        assert_eq!(result.evidence.request_digest, genesis_request_digest(&task));
        assert_eq!(result.evidence.owner_approval.unwrap().authority_id.0, "owner:root");
    }

    #[test]
    fn owner_approval_rejects_changed_task_intent() {
        let original = task();
        let signed = approval(&original);
        let mut changed = original;
        changed.intent = "different task intent".into();
        let result = evaluate_genesis_task_with_owner_approval(
            &PolicyEngine::new("parallel-12-test"),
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
