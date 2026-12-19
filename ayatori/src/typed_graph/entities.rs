//! Entities used by the typed graph.
//!
//! Most are re-exported from `crate::entities`; the ones that do not exist there yet
//! (`NonAdversarialError`, `UnattributableFailure`, `Either`) are defined here.

use alloc::string::String;

pub(crate) use crate::{
    entities::{
        Erasable, FullName, MaybeAttributableError, PartyGroup, RuntimeError, SenderError, SerdeAdapter, SignedValue,
        SpuriousError, ThirdPartyError, Value,
    },
    traits::{SessionParameters, WireFormat},
};

/// The error type for functions that cannot fail because of other parties (`sf-inf`).
///
/// Neither variant is any party's fault: a runtime error is caused by a local problem (a bug, misconfiguration,
/// resource exhaustion), and a spurious error happens by chance, with negligible probability.
///
/// Replaces `ayatori`'s `UnattributableError`, which has the same variants,
/// but whose name suggests failures of unattributable (`sf-u`) functions.
#[derive(Debug, Clone)]
pub enum NonAdversarialError {
    /// An error that happened by chance, with negligible probability.
    Spurious(SpuriousError),
    /// A local problem (a bug, misconfiguration, resource exhaustion).
    Runtime(RuntimeError),
}

impl From<RuntimeError> for NonAdversarialError {
    fn from(source: RuntimeError) -> Self {
        Self::Runtime(source)
    }
}

impl From<SpuriousError> for NonAdversarialError {
    fn from(source: SpuriousError) -> Self {
        Self::Spurious(source)
    }
}

/// The error type for `sf-u` functions.
///
/// In addition to the [`NonAdversarialError`] variants, it has an actual unattributable protocol failure.
#[derive(Debug, Clone)]
pub enum UnattributableFailure {
    /// A failure that some party could have caused, but which cannot be blamed on anyone.
    Failure(String),
    /// An error that happened by chance, with negligible probability.
    Spurious(SpuriousError),
    /// A local problem (a bug, misconfiguration, resource exhaustion).
    Runtime(RuntimeError),
}

impl From<RuntimeError> for UnattributableFailure {
    fn from(source: RuntimeError) -> Self {
        Self::Runtime(source)
    }
}

impl From<SpuriousError> for UnattributableFailure {
    fn from(source: SpuriousError) -> Self {
        Self::Spurious(source)
    }
}

/// The result of a fork function, or the value of a `merge` node: one of two values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Either<L, R> {
    /// The left value.
    Left(L),
    /// The right value.
    Right(R),
}
