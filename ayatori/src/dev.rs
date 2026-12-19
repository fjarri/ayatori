//! Tools for testing protocols.

// Disabled while the internals are switched to the new graph API (Phase C1).
#[cfg(any())]
mod replacements;
#[cfg(any())]
mod run_sync;
mod session_parameters;
mod wire_format;

#[cfg(any())]
#[cfg(feature = "tokio")]
pub mod tokio;

#[cfg(any())]
pub use replacements::Replacement;
#[cfg(any())]
pub use run_sync::{BlockMessagesRule, ExecutionResult, RunSyncConfig, run_sessions_sync};
pub use session_parameters::{TestHasher, TestSessionParams, TestSigner, TestVerifier};
pub use wire_format::{BinaryFormat, HumanReadableFormat};
