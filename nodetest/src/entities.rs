//! Stand-ins for `ayatori::entities`.
//!
//! The public items are re-exported from `ayatori`.
//! The crate-private ones (`Value`) are replaced by minimal local versions,
//! and the ones that do not exist yet (`UnattributableFailure`) are defined here.

use alloc::{string::String, sync::Arc};
use core::{
    any::Any,
    fmt::{self, Debug},
};

pub use ayatori::protocol_author_api::{
    Erasable, MaybeAttributableError, RuntimeError, SessionParameters, SpuriousError, ThirdPartyError,
    UnattributableError,
};

/// Stand-in for `ayatori::entities::Value` (crate-private there).
#[derive(Clone)]
pub struct Value(Arc<dyn Any + Send + Sync>);

impl Value {
    pub fn new<T: Erasable>(value: T) -> Self {
        Self(Arc::new(value))
    }

    pub fn downcast_ref<T: Erasable>(&self) -> Result<&T, RuntimeError> {
        self.0
            .downcast_ref::<T>()
            .ok_or_else(|| RuntimeError::new("Unexpected value type"))
    }
}

impl Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Value(..)")
    }
}

/// The error type for `sf-u` functions.
///
/// The existing `UnattributableError` only has the spurious and runtime variants,
/// which makes it the error of *infallible* functions in the formalism's terms.
/// This adds an actual unattributable protocol failure.
#[derive(Debug, Clone)]
pub enum UnattributableFailure {
    /// A failure that some party could have caused, but which cannot be blamed on anyone.
    Failure(String),
    Spurious(SpuriousError),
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
