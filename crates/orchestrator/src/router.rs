use policy_engine::RiskAssessmentStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    ContinueToGate,
    Reject,
    Escalate,
}

pub struct LocalOrchestrator;

impl LocalOrchestrator {
    /// Route assessment evidence to GateOne; this layer never dispatches tools.
    pub fn route(status: RiskAssessmentStatus) -> Route {
        match status {
            RiskAssessmentStatus::NoRiskFlag
            | RiskAssessmentStatus::OwnerApprovalVerified => Route::ContinueToGate,
            RiskAssessmentStatus::RiskFlag | RiskAssessmentStatus::OwnerDenied => Route::Reject,
            RiskAssessmentStatus::HumanApprovalRequired => Route::Escalate,
        }
    }
}
