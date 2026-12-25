#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskAssessmentStatus {
    NoRiskFlag,
    RiskFlag,
    HumanApprovalRequired,
    OwnerApprovalVerified,
    OwnerDenied,
}
