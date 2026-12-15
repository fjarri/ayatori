//! Scalar nodes and their internal representation.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::marker::PhantomData;

use derive_where::derive_where;

use crate::{entities::SessionParameters, functions::ScalarFunction};

pub(crate) type ScalarRef<SP> = Arc<ScalarNode<SP>>;

/// A scalar node (`s`) whose value has type `T`.
///
/// Never handed to the user bare: it is always wrapped in one of the class newtypes
/// ([`Infallible`](crate::Infallible), [`Attributable`](crate::Attributable),
/// [`Unattributable`](crate::Unattributable)).
#[derive_where(Debug)]
pub struct Scalar<SP: SessionParameters, T> {
    pub(crate) node: ScalarRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Scalar<SP, T> {
    pub(crate) fn new(kind: ScalarKind<SP>) -> Self {
        Self::from_node(Arc::new(ScalarNode {
            kind,
            dependencies: Vec::new(),
        }))
    }

    fn from_node(node: ScalarRef<SP>) -> Self {
        Self {
            node,
            phantom: PhantomData,
        }
    }

    pub(crate) fn strong_ref(&self) -> Self {
        Self::from_node(self.node.clone())
    }

    pub(crate) fn with_dependency(self, dependency: ScalarRef<SP>) -> Self {
        let mut node = Arc::unwrap_or_clone(self.node);
        node.dependencies.push(dependency);
        Self::from_node(Arc::new(node))
    }
}

#[derive_where(Debug, Clone)]
pub struct ScalarNode<SP: SessionParameters> {
    pub(crate) kind: ScalarKind<SP>,
    /// Only scalar dependencies for now; `sent` will be added here later.
    pub(crate) dependencies: Vec<ScalarRef<SP>>,
}

#[derive_where(Debug, Clone)]
pub enum ScalarKind<SP: SessionParameters> {
    /// `public-data` leaf.
    PublicInput { name: String },
    /// `sf(s...) -> s`; the class of the function is recorded in `function`.
    Compute {
        name: String,
        function: ScalarFunction<SP>,
        args: Vec<ScalarRef<SP>>,
    },
}
