use crate::{Capability, NetworkBoundary};

/// Authorization subject. This is not the creator or provenance source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(pub String);

/// Governance owner identity. This is not an execution authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityId(pub String);

/// Identity that created or authored the task/artifact being evaluated.
/// Kept distinct from PrincipalId and from provenance source/process metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatorId(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeVersion(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalType { Human, AiModel, Service, Device }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: PrincipalId,
    pub principal_type: PrincipalType,
    pub role: Role,
    pub runtime_version: RuntimeVersion,
    pub capabilities: Vec<Capability>,
    pub network_boundary: NetworkBoundary,
    pub governance_owner: IdentityId,
    pub audit_enabled: bool,
}

impl Principal {
    pub fn has_capability(&self, requested: &Capability, now: std::time::SystemTime) -> bool {
        self.capabilities.iter().any(|granted| granted.allows(requested, now))
    }
}
