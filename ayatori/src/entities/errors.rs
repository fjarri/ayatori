use alloc::string::String;
use core::fmt::{Debug, Display};

use serde::{Deserialize, Serialize};

use crate::{
    traced_error::{Traceable, TracedError},
    traits::SessionParameters,
};

/// An error returned when attempting to downcast from a larger union type to a smaller one (or a single type),
/// and the variant of the larger union is not present in the smalle one.
#[derive(Debug, Clone, Copy, displaydoc::Display)]
#[displaydoc("Failed to narrow down a union")]
pub struct UnionCastError;

impl core::error::Error for UnionCastError {}

/// A randomly occuring error that is not a result of a misuse of the API, or malicious actions of other parties.
///
/// Getting this error during a protocol execution means that the protocol can just be restarted
/// with the same participants.
///
/// An example of when this error can occur would be a protocol
/// where every party generates a secret random curve scalar `x_i`, and reveals the curve point `g^{x_i}`.
/// It is possible that by no fault of any party these would add up to the infinity point,
/// in which case this error will be returned.
#[derive(displaydoc::Display, Debug, Clone)]
#[displaydoc("Spurious error: {0}")]
pub struct SpuriousError(String);

impl SpuriousError {
    /// Creates a new error with the given description.
    pub fn new(description: impl Into<String>) -> Self {
        Self(description.into())
    }
}

impl core::error::Error for SpuriousError {}

/// An error where some check that couldn't be ensured via the type system failed ar runtime.
///
/// This error indicates that there is either a problem with the environment, or there is a bug in the code.
/// The protocol should not be restarted until the problem is fixed.
#[derive(displaydoc::Display, Debug, Clone)]
#[displaydoc("Runtime error: {0}")]
pub struct RuntimeError(TracedError);

impl RuntimeError {
    /// Creates a new error with the given description.
    #[track_caller]
    pub fn new(description: impl Into<String>) -> Self {
        Self(TracedError::new(description))
    }
}

impl Traceable for RuntimeError {
    #[track_caller]
    fn with_context(self, context: impl Into<String>) -> Self {
        Self(self.0.with_context(context))
    }
}

impl core::error::Error for RuntimeError {}

/// An error occuring during a computation that may be attributable to a specific party.
#[derive(displaydoc::Display, Debug, Clone)]
pub enum MaybeAttributableError<E> {
    /// An environment error or a bug. See [`RuntimeError`].
    #[displaydoc("{0}")]
    Runtime(RuntimeError),
    /// The attributable variant. See the documentation for the specific type.
    #[displaydoc("{0}")]
    Attributable(E),
}

impl<E> From<RuntimeError> for MaybeAttributableError<E> {
    fn from(source: RuntimeError) -> Self {
        Self::Runtime(source)
    }
}

/// An error attributable to the party with the element's ID.
#[derive(displaydoc::Display, Debug, Clone, Serialize, Deserialize)]
#[displaydoc("Sender error: {description}")]
pub struct SenderError {
    description: String,
}

impl<E: Debug + Display> core::error::Error for MaybeAttributableError<E> {}

impl SenderError {
    /// Creates a new error with the given description.
    pub fn new(description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
        }
    }
}

impl From<SenderError> for MaybeAttributableError<SenderError> {
    fn from(source: SenderError) -> Self {
        Self::Attributable(source)
    }
}

impl core::error::Error for SenderError {}

/// An error attributable to a specific party (an `sf-a` function failure).
///
/// The party is banned, but no evidence is produced.
#[derive(displaydoc::Display)]
#[derive_where::derive_where(Debug, Clone)]
#[displaydoc("Attributable error: {description}")]
pub struct ThirdPartyError<SP: SessionParameters> {
    guilty_party: SP::Verifier,
    description: String,
}

impl<SP: SessionParameters> ThirdPartyError<SP> {
    /// Creates a new error with the given description, blaming `guilty_party`.
    pub fn new(description: impl Into<String>, guilty_party: &SP::Verifier) -> Self {
        Self {
            guilty_party: guilty_party.clone(),
            description: description.into(),
        }
    }

    /// Returns the guilty party and the description.
    pub(crate) fn unpack(self) -> (SP::Verifier, String) {
        (self.guilty_party, self.description)
    }
}

impl<SP: SessionParameters> From<ThirdPartyError<SP>> for MaybeAttributableError<ThirdPartyError<SP>> {
    fn from(source: ThirdPartyError<SP>) -> Self {
        Self::Attributable(source)
    }
}

impl<SP: SessionParameters> core::error::Error for ThirdPartyError<SP> {}

/// The result of checking an evidence of malicious behavior of a protocol participant.
#[derive(displaydoc::Display, Debug, Clone)]
pub enum EvidenceVerdict {
    /// The evidence was found to be conclusive.
    #[displaydoc("Valid evidence")]
    Valid,
    /// There were problems with the evidence (missing data, incorrectly signed messages,
    /// the data was found to be self-consistent and not leading to failures etc).
    #[displaydoc("Invalid evidence: {0}")]
    Invalid(String),
}

impl EvidenceVerdict {
    /// Creates a new "valid" verdict.
    #[must_use]
    pub fn valid() -> Self {
        Self::Valid
    }

    /// Creates a new "invalid" verdict with an associated description.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}
