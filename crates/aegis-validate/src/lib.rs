//! aegis-validate — the zero-false-positive layer (XBOW's secret).
//!
//! Validators are non-AI code. An agent's candidate finding is only a
//! rumor until a validator independently reproduces it: canary tokens,
//! OOB interaction (own interactsh-class server), request replay,
//! sanitizer/crash checks. Nothing enters the report unverified.

pub mod cmd;
pub mod file_path;
pub mod finding;
pub mod generic;
pub mod invivo;
pub mod probe;
pub mod replay;
pub mod sqli;
pub mod ssrf;
pub mod ssti;
pub mod state_diff;
pub mod validator;
pub mod verdict;
pub mod web2;
pub mod xss;

pub use cmd::CmdInjectionValidator;
pub use file_path::FilePathValidator;
pub use finding::{Finding, FindingClass, Severity};
pub use generic::{CorsValidator, InfoDisclosureValidator, JwtValidator, XxeValidator};
pub use probe::{ProbeClient, ProbeResponse};
pub use replay::{ClassBoundReplayValidator, ReplayValidator};
pub use sqli::SqliValidator;
pub use ssrf::SsrfValidator;
pub use ssti::SstiValidator;
pub use validator::{evidence_headers, send_value, Validator, ValidatorRegistry};
pub use verdict::Verdict;
pub use web2::{
    BusinessLogicValidator, CsrfValidator, DeserValidator, FileUploadValidator,
    HostHeaderValidator, IdorValidator, OpenRedirectValidator, RaceValidator, SecretsValidator,
};
pub use xss::XssValidator;
