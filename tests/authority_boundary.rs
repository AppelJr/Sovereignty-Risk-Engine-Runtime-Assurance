#[cfg(test)]
mod tests {
    use orchestrator::{LocalOrchestrator, Route};
    use policy_engine::{RiskAssessmentContext, RiskAssessmentStatus, RiskAssessmentRequest, RiskAssessmentEngine};
    use principal::{
        Capability, CapabilityAction, IdentityId, NetworkBoundary, Principal, PrincipalId,
        PrincipalType, Role, RuntimeVersion,
    };

    fn principal() -> Principal {
        Principal {
            id: PrincipalId("analysis-runtime".into()),
            principal_type: PrincipalType::AiModel,
            role: Role("analysis".into()),
            runtime_version: RuntimeVersion("1.0".into()),
            capabilities: vec![Capability::new(CapabilityAction::Analyze, "workspace/project-a")],
            network_boundary: NetworkBoundary::LocalOnly,
            governance_owner: IdentityId("owner".into()),
            audit_enabled: true,
        }
    }

    fn context() -> RiskAssessmentContext {
        RiskAssessmentContext {
            creator_id: principal::CreatorId("creator:test".into()),
            provenance: provenance::ProvenanceRecord {
                source_ref: provenance::SourceRef("source:test".into()),
                process_ref: provenance::ProcessRef("risk-engine:test".into()),
                artifact_digest: provenance::ArtifactDigest("a".repeat(64)),
                envelope_digest: provenance::EnvelopeDigest("b".repeat(64)),
            },
        }
    }

    #[test]
    fn risk_engine_reports_assessment_without_granting_authority() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-1".into(),
            request_digest: format!("blake3:{}", "a".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        let evidence = RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()).unwrap();
        assert_eq!(evidence.status, RiskAssessmentStatus::NoRiskFlag);
        assert_eq!(evidence.principal_id, value.id);
        assert_eq!(evidence.rule, "scoped-capability-match");
    }

    #[test]
    fn output_requires_human_approval() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-output".into(),
            request_digest: format!("blake3:{}", "b".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/project-a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()).unwrap().status,
            RiskAssessmentStatus::HumanApprovalRequired
        );
    }

    #[test]
    fn orchestrator_routes_without_authorizing() {
        assert_eq!(LocalOrchestrator::route(RiskAssessmentStatus::NoRiskFlag), Route::ContinueToGate);
        assert_eq!(LocalOrchestrator::route(RiskAssessmentStatus::RiskFlag), Route::Reject);
        assert_eq!(
            LocalOrchestrator::route(RiskAssessmentStatus::HumanApprovalRequired),
            Route::Escalate
        );
    }

    #[test]
    fn disabled_audit_is_denied() {
        let mut value = principal();
        value.audit_enabled = false;
        let request = RiskAssessmentRequest {
            request_id: "request-disabled-audit".into(),
            request_digest: format!("blake3:{}", "c".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()).unwrap().status,
            RiskAssessmentStatus::RiskFlag
        );
    }
}
