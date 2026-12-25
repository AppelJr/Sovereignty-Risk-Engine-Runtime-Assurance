//! Genesis task adapter for the risk engine.
//!
//! Creator attribution, authorization subject, and source/process provenance
//! are independent values. Provenance is preserved as evidence metadata only;
//! it does not grant permission or authenticate a signer.
use principal::{Capability, CapabilityAction, CreatorId, Principal, PrincipalId};
use policy_engine::{
    RiskAssessmentContext, RiskAssessmentRequest, RiskAssessmentEvidence, RiskAssessmentStatus, RiskAssessmentEngine,
};
use provenance::{
    ArtifactDigest, EnvelopeDigest, ProcessRef, ProvenanceRecord, SourceRef,
};

use crate::{LocalOrchestrator, Route};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisTaskRef {
    pub task_id: String,
    pub requester_id: PrincipalId,
    pub creator_id: CreatorId,
    pub intent: String,
    pub target: String,
    pub scope: String,
    pub task_digest: String,
    pub provenance: ProvenanceRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParallelRiskAssessment {
    pub task_id: String,
    pub assessment: RiskAssessmentEvidence,
    pub route: Route,
}

pub fn assess_genesis_task(
    engine: &RiskAssessmentEngine,
    principal: &Principal,
    task: &GenesisTaskRef,
) -> Result<ParallelRiskAssessment, &'static str> {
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

    let operation = Capability::new(CapabilityAction::Analyze, task.scope.clone());
    let request = RiskAssessmentRequest {
        request_id: task.task_id.clone(),
        request_digest: genesis_request_digest(task),
        target_id: task.target.clone(),
        principal_id: task.requester_id.clone(),
        operation,
    };
    let context = RiskAssessmentContext {
        creator_id: task.creator_id.clone(),
        provenance: task.provenance.clone(),
    };
    let assessment = engine.assess(principal, &request, &context)
        .map_err(|_| "invalid risk assessment evidence context")?;
    let route = LocalOrchestrator::route(assessment.status);

    Ok(ParallelRiskAssessment {
        task_id: task.task_id.clone(),
        assessment,
        route,
    })
}

/// Pass through the exact BLAKE3-512 digest created by Genesis v3.
/// The Risk Engine must not independently reserialize or rehash the envelope.
pub fn genesis_request_digest(task: &GenesisTaskRef) -> String {
    task.task_digest.clone()
}

pub(crate) fn valid_task_digest(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("blake3:") else { return false };
    hex.len() == 128 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use principal::{IdentityId, NetworkBoundary, PrincipalType, Role, RuntimeVersion};

    fn principal(audit_enabled: bool, scope: Option<&str>) -> Principal {
        Principal {
            id: PrincipalId("principal:operator".into()),
            principal_type: PrincipalType::Human,
            role: Role("operator".into()),
            runtime_version: RuntimeVersion("test".into()),
            capabilities: scope.map(|value| vec![Capability::new(CapabilityAction::Analyze, value)]).unwrap_or_default(),
            network_boundary: NetworkBoundary::LocalOnly,
            governance_owner: IdentityId("owner:root".into()),
            audit_enabled,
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
            task_id: "genesis-001".into(),
            requester_id: PrincipalId("principal:operator".into()),
            creator_id: CreatorId("creator:artifact-author".into()),
            intent: "analyze repository".into(),
            target: "repo://Sovereignty-0ne/GitSovereign".into(),
            scope: "repository/read".into(),
            task_digest: format!("blake3:{}", "a".repeat(128)),
            provenance: provenance(),
        }
    }

    #[test]
    fn authorization_subject_creator_and_provenance_are_separate() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let result = assess_genesis_task(&engine, &principal(true, Some("repository/*")), &task()).unwrap();
        assert_eq!(result.assessment.status, RiskAssessmentStatus::NoRiskFlag);
        assert_eq!(result.route, Route::ContinueToGate);
        assert_eq!(result.assessment.principal_id.0, "principal:operator");
        assert_eq!(result.assessment.creator_id.0, "creator:artifact-author");
        assert_ne!(result.assessment.principal_id.0, result.assessment.creator_id.0);
        assert_eq!(result.assessment.provenance.source_ref.0, "repo://sovereignty/risk-engine@commit");
        assert_eq!(result.assessment.provenance.process_ref.0, "genesis/evaluate/v1");
        assert_eq!(result.assessment.provenance.envelope_digest.0, "a".repeat(64));
    }

    #[test]
    fn creator_identity_does_not_grant_authorization() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let result = assess_genesis_task(&engine, &principal(true, None), &task()).unwrap();
        assert_eq!(result.assessment.creator_id.0, "creator:artifact-author");
        assert_eq!(result.assessment.status, RiskAssessmentStatus::RiskFlag);
        assert_eq!(result.route, Route::Reject);
    }

    #[test]
    fn disabled_audit_fails_closed() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let result = assess_genesis_task(&engine, &principal(false, Some("repository/*")), &task()).unwrap();
        assert_eq!(result.assessment.status, RiskAssessmentStatus::RiskFlag);
        assert_eq!(result.route, Route::Reject);
    }

    #[test]
    fn requester_mismatch_is_rejected() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let mut value = task();
        value.requester_id = PrincipalId("principal:other".into());
        assert_eq!(
            assess_genesis_task(&engine, &principal(true, Some("repository/*")), &value),
            Err("requester does not match authenticated principal")
        );
    }

    #[test]
    fn missing_creator_is_rejected() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let mut value = task();
        value.creator_id = CreatorId(" ".into());
        assert_eq!(
            assess_genesis_task(&engine, &principal(true, Some("repository/*")), &value),
            Err("creator identity required")
        );
    }

    #[test]
    fn malformed_provenance_digest_is_rejected() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let mut value = task();
        value.provenance.artifact_digest = ArtifactDigest("not-a-digest".into());
        assert_eq!(
            assess_genesis_task(&engine, &principal(true, Some("repository/*")), &value),
            Err("invalid provenance record")
        );
    }

    #[test]
    fn missing_provenance_source_is_rejected() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let mut value = task();
        value.provenance.source_ref = SourceRef(String::new());
        assert_eq!(
            assess_genesis_task(&engine, &principal(true, Some("repository/*")), &value),
            Err("invalid provenance record")
        );
    }

    #[test]
    fn adapter_preserves_the_exact_genesis_v3_digest() {
        let original = task();
        let mut changed = task();
        changed.task_digest = format!("blake3:{}", "b".repeat(128));
        assert_eq!(genesis_request_digest(&original), original.task_digest);
        assert_ne!(genesis_request_digest(&original), genesis_request_digest(&changed));
        assert_eq!(genesis_request_digest(&original).len(), 135);
    }
    #[test]
    fn scope_mismatch_returns_risk_flag_for_gate() {
        let engine = RiskAssessmentEngine::new("parallel-12-test");
        let result = assess_genesis_task(&engine, &principal(true, Some("repository/write")), &task()).unwrap();
        assert_eq!(result.assessment.status, RiskAssessmentStatus::RiskFlag);
        assert_eq!(result.route, Route::Reject);
    }
}
