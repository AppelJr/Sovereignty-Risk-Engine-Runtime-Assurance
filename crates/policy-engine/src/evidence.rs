use crate::AuthorizationDecision;
use principal::{CreatorId, PrincipalId};
use provenance::ProvenanceRecord;

/// Decision evidence keeps the authorization subject, creator attribution,
/// and source/process provenance in separate typed fields. No signer identity
/// or authorization is inferred from provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionEvidence {
    pub decision: AuthorizationDecision,
    pub principal_id: PrincipalId,
    pub creator_id: CreatorId,
    pub provenance: ProvenanceRecord,
    pub policy_version: String,
    pub rule: String,
    pub timestamp: u64,
}
