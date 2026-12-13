#[cfg(test)]
mod tests {
    use orchestrator::{LocalOrchestrator, Route};
    use policy_engine::{AuthorizationDecision, AuthorizationRequest, PolicyEngine};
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

    #[test]
    fn policy_engine_owns_authorization_decisions() {
        let value = principal();
        let request = AuthorizationRequest {
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        let evidence = PolicyEngine::new("1.0").authorize(&value, &request);
        assert_eq!(evidence.decision, AuthorizationDecision::Allowed);
        assert_eq!(evidence.principal_id, value.id);
        assert_eq!(evidence.rule, "scoped-capability-match");
    }

    #[test]
    fn output_requires_human_approval() {
        let value = principal();
        let request = AuthorizationRequest {
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::GenerateOutput, "workspace/project-a"),
        };
        assert_eq!(
            PolicyEngine::new("1.0").authorize(&value, &request).decision,
            AuthorizationDecision::HumanApprovalRequired
        );
    }

    #[test]
    fn orchestrator_routes_without_authorizing() {
        assert_eq!(LocalOrchestrator::route(AuthorizationDecision::Denied), Route::Reject);
        assert_eq!(
            LocalOrchestrator::route(AuthorizationDecision::HumanApprovalRequired),
            Route::Escalate
        );
    }

    #[test]
    fn disabled_audit_is_denied() {
        let mut value = principal();
        value.audit_enabled = false;
        let request = AuthorizationRequest {
            principal_id: value.id.clone(),
            operation: Capability::new(CapabilityAction::Analyze, "workspace/project-a"),
        };
        assert_eq!(
            PolicyEngine::new("1.0").authorize(&value, &request).decision,
            AuthorizationDecision::Denied
        );
    }
}
