use crate::{OwnerApprovalEvidence, RiskAssessmentStatus};
use principal::{CreatorId, PrincipalId};
use provenance::ProvenanceRecord;

/// Risk assessment evidence keeps the subject, creator attribution, and provenance
/// separate. It is an input to GateOne and never grants execution authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessmentEvidence {
    pub request_id: String,
    pub request_digest: String,
    pub target_id: String,
    pub status: RiskAssessmentStatus,
    pub principal_id: PrincipalId,
    pub creator_id: CreatorId,
    pub provenance: ProvenanceRecord,
    pub policy_version: String,
    pub rule: String,
    pub timestamp: u64,
    pub owner_approval: Option<OwnerApprovalEvidence>,
}
