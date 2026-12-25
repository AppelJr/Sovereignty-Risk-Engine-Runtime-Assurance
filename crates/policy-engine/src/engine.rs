use principal::{Capability, CreatorId, Principal, PrincipalId};
use provenance::{ProvenanceError, ProvenanceRecord};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{RiskAssessmentEvidence, RiskAssessmentStatus};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessmentRequest {
    pub request_id: String,
    pub request_digest: String,
    pub target_id: String,
    pub principal_id: PrincipalId,
    pub operation: Capability,
}

/// Attribution and provenance are required evidence inputs, but neither grants
/// permission. The risk assessment is derived only from the authenticated
/// principal, its capabilities, and the policy rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessmentContext {
    pub creator_id: CreatorId,
    pub provenance: ProvenanceRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskAssessmentContextError {
    MissingRequestId,
    MissingRequestDigest,
    InvalidRequestDigest,
    MissingTarget,
    MissingCreator,
    InvalidProvenance(ProvenanceError),
}

pub struct RiskAssessmentEngine {
    policy_version: String,
}

impl RiskAssessmentEngine {
    pub fn new(policy_version: impl Into<String>) -> Self {
        Self { policy_version: policy_version.into() }
    }

    pub fn assess(
        &self,
        principal: &Principal,
        request: &RiskAssessmentRequest,
        context: &RiskAssessmentContext,
    ) -> Result<RiskAssessmentEvidence, RiskAssessmentContextError> {
        if request.request_id.trim().is_empty() {
            return Err(RiskAssessmentContextError::MissingRequestId);
        }
        if request.request_digest.trim().is_empty() {
            return Err(RiskAssessmentContextError::MissingRequestDigest);
        }
        if !valid_blake3_digest(&request.request_digest) {
            return Err(RiskAssessmentContextError::InvalidRequestDigest);
        }
        if request.target_id.trim().is_empty() {
            return Err(RiskAssessmentContextError::MissingTarget);
        }
        if context.creator_id.0.trim().is_empty() {
            return Err(RiskAssessmentContextError::MissingCreator);
        }
        context.provenance.validate()
            .map_err(RiskAssessmentContextError::InvalidProvenance)?;

        let (status, rule) = if principal.id != request.principal_id {
            (RiskAssessmentStatus::RiskFlag, "principal-mismatch")
        } else if !principal.audit_enabled {
            (RiskAssessmentStatus::RiskFlag, "audit-required")
        } else if matches!(request.operation.action, principal::CapabilityAction::GenerateOutput) {
            (RiskAssessmentStatus::HumanApprovalRequired, "human-approval-required")
        } else if principal.has_capability(&request.operation, SystemTime::now()) {
            (RiskAssessmentStatus::NoRiskFlag, "scoped-capability-match")
        } else {
            (RiskAssessmentStatus::RiskFlag, "capability-or-scope-mismatch")
        };

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(RiskAssessmentEvidence {
            request_id: request.request_id.clone(),
            request_digest: request.request_digest.clone(),
            target_id: request.target_id.clone(),
            status,
            principal_id: principal.id.clone(),
            creator_id: context.creator_id.clone(),
            provenance: context.provenance.clone(),
            policy_version: self.policy_version.clone(),
            rule: rule.to_string(),
            timestamp,
            owner_approval: None,
        })
    }
}


fn valid_blake3_digest(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("blake3:") else { return false };
    hex.len() == 128 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}
