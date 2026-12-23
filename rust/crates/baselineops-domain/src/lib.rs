//! Strict, versioned contracts shared by `BaselineOps` v3 components.
//!
//! The crate deliberately keeps execution-specific implementation details out
//! of its types.  Profiles describe requested work, plans bind that work to a
//! particular host and observation, and results describe what actually ran.

#![forbid(unsafe_code)]

mod canonical;
mod error;
mod findings;
mod ids;
mod load;
mod model;
mod profile_run;
mod validate;
mod worker_time;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod tests;

pub use canonical::{
    Sha256Digest, canonical_json_bytes, canonical_json_digest, canonical_json_value,
};
pub use error::{DomainError, DomainResult};
pub use findings::NativeFindings;
pub use ids::{
    ActionId, ArtifactId, CapabilityId, FindingId, LogicalResourceId, PlanId, ProfileId, ResultId,
    RunId,
};
pub use load::{JsonLoadLimits, load_json, load_json_file, load_plan_json, load_profile_json};
pub use model::{
    ActionReceiptV3, ActionResultV3, ActionStatus, ArtifactKind, ArtifactV3, ExecutionIntent,
    ExitCode, FindingStatus, FindingV3, HostIdentity, HostIdentityV3, InputIdentityV3, JsonMap,
    ObservedStateV3, ObservedValueV3, Operation, OsFamily, PlanSchemaVersion, PlanV3, PlanV4,
    PlannedActionV3, PreconditionV3, Privilege, ProfileDefaultsV3, ProfileStepV3, ProfileV3,
    RebootRequirement, ResourceBindingV3, ResourceKind, ResultStatus, ResultV3, Reversibility,
    RiskLevel, SchemaVersion, Severity, SourceIdentityV3, SourceKind, ToolIdentityV3,
    WorkerResultV3,
};
pub use profile_run::ProfileRun;
pub use validate::{PlanValidationContext, ProfileValidation, TopologicalOrder, VerifiedPlan};
pub use worker_time::{RESULT_DELIVERY_GRACE, WORKER_LIFETIME, worker_session_end};

/// Maximum number of entries accepted in a typed parameter or metadata map.
pub const MAX_TYPED_MAP_ENTRIES: usize = 256;
