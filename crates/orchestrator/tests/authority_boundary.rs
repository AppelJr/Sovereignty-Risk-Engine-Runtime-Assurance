#[cfg(test)]
mod tests {
    use orchestrator::{LocalOrchestrator, Route};
    use policy_engine::{RiskAssessmentContext, RiskAssessmentContextError, RiskAssessmentStatus, RiskAssessmentRequest, RiskAssessmentEngine};
    use principal::{
        Capability, CapabilityAction, CreatorId, IdentityId, NetworkBoundary, Principal, PrincipalId,
        PrincipalType, Role, RuntimeVersion,
    };

    fn principal() -> Principal {
        Principal {
            id: PrincipalId("analysis-runtime".into()),
            principal_type: PrincipalType::AiModel,
            role: Role("analysis".into()),
            runtime_version: RuntimeVersion("1.0".into()),
            capabilities: vec![Capability::new(
                CapabilityAction::Analyze,
                "workspace/project-a",
            )],
            network_boundary: NetworkBoundary::LocalOnly,
            governance_owner: IdentityId("owner".into()),
            audit_enabled: true,
        }
    }

    fn context() -> RiskAssessmentContext {
        RiskAssessmentContext {
            creator_id: CreatorId("human-owner".into()),
            provenance: provenance::ProvenanceRecord {
                source_ref: provenance::SourceRef("source:owner-request".into()),
                process_ref: provenance::ProcessRef("policy-engine:test".into()),
                artifact_digest: provenance::ArtifactDigest("a".repeat(64)),
                envelope_digest: provenance::EnvelopeDigest("b".repeat(64)),
            },
        }
    }

    #[test]
    fn risk_engine_emits_non_authoritative_assessment_evidence() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-analyze-a".into(),
            request_digest: format!("blake3:{}", "a".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        let evidence = RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()).unwrap();

        assert_eq!(evidence.status, RiskAssessmentStatus::NoRiskFlag);
        assert_eq!(evidence.target_id, request.target_id);
        assert_eq!(evidence.policy_version, "1.0");
        assert_eq!(evidence.rule, "scoped-capability-match");
    }

    #[test]
    fn missing_request_id_is_rejected() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: " ".into(),
            request_digest: format!("blake3:{}", "d".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()),
            Err(RiskAssessmentContextError::MissingRequestId)
        );
    }

    #[test]
    fn missing_target_is_rejected() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-missing-target".into(),
            request_digest: format!("blake3:{}", "e".repeat(128)),
            target_id: " ".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()),
            Err(RiskAssessmentContextError::MissingTarget)
        );
    }

    #[test]
    fn blake3_256_bit_request_digest_is_rejected() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-wrong-digest-width".into(),
            request_digest: format!("blake3:{}", "f".repeat(64)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        assert_eq!(
            RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()),
            Err(RiskAssessmentContextError::InvalidRequestDigest)
        );
    }

    #[test]
    fn scope_mismatch_is_denied() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-analyze-b".into(),
            request_digest: format!("blake3:{}", "b".repeat(128)),
            target_id: "workspace/project-a".into(),
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-b"),
        };
        let evidence = RiskAssessmentEngine::new("1.0").assess(&value, &request, &context()).unwrap();

        assert_eq!(evidence.status, RiskAssessmentStatus::RiskFlag);
    }

    #[test]
    fn output_requires_human_approval() {
        let value = principal();
        let request = RiskAssessmentRequest {
            request_id: "request-generate-a".into(),
            request_digest: format!("blake3:{}", "c".repeat(128)),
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
        assert_eq!(
            LocalOrchestrator::route(RiskAssessmentStatus::NoRiskFlag),
            Route::ContinueToGate
        );
        assert_eq!(
            LocalOrchestrator::route(RiskAssessmentStatus::RiskFlag),
            Route::Reject
        );
        assert_eq!(
            LocalOrchestrator::route(RiskAssessmentStatus::HumanApprovalRequired),
            Route::Escalate
        );
    }
}
