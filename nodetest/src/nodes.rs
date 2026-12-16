//! Scalar nodes and their internal representation.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::marker::PhantomData;

use derive_where::derive_where;

use crate::{
    entities::{RuntimeError, SessionParameters},
    functions::ScalarFunction,
};

/// A shared reference to a type-erased scalar node.
///
/// This is the only internal type that appears in (sealed) trait signatures, so it is `pub`,
/// but it lives in a private module and is not re-exported, so users cannot name it.
/// Its field is private, which keeps `ScalarNode` itself `pub(crate)`.
#[derive_where(Debug, Clone)]
pub struct ScalarRef<SP: SessionParameters>(Arc<ScalarNode<SP>>);

impl<SP: SessionParameters> ScalarRef<SP> {
    fn new(node: ScalarNode<SP>) -> Self {
        Self(Arc::new(node))
    }

    pub(crate) fn node(&self) -> &ScalarNode<SP> {
        &self.0
    }

    /// Identifies the node: two references are equal if they point to the same node.
    pub(crate) fn id(&self) -> usize {
        Arc::as_ptr(&self.0).addr()
    }
}

/// A scalar node (`s`) whose value has type `T`.
///
/// Never handed to the user bare: it is always wrapped in one of the class newtypes
/// ([`Public`](crate::Public), [`Attributable`](crate::Attributable),
/// [`Unattributable`](crate::Unattributable)).
#[derive_where(Debug)]
pub struct Scalar<SP: SessionParameters, T> {
    pub(crate) node: ScalarRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Scalar<SP, T> {
    pub(crate) fn new(kind: ScalarKind<SP>) -> Self {
        Self::from_node(ScalarRef::new(ScalarNode {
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

    /// Adds a dependency to a node that has not been used anywhere yet.
    ///
    /// If the node is already referenced by other nodes (as an argument or a dependency),
    /// adding a dependency would require cloning it, which would create two nodes with the same slot name,
    /// and the existing references would not see the dependency. So this is an error instead.
    pub(crate) fn with_dependency(self, dependency: ScalarRef<SP>) -> Result<Self, RuntimeError> {
        let node = Arc::try_unwrap(self.node.0).map_err(|node| {
            RuntimeError::new(format!(
                "Cannot add a dependency to node `{}`: it is already used by other nodes. \
                Dependencies must be added right after the node is created.",
                node.kind.name()
            ))
        })?;
        let mut node = node;
        node.dependencies.push(dependency);
        Ok(Self::from_node(ScalarRef::new(node)))
    }
}

#[derive_where(Debug, Clone)]
pub(crate) struct ScalarNode<SP: SessionParameters> {
    pub(crate) kind: ScalarKind<SP>,
    /// Only scalar dependencies for now; `sent` will be added here later.
    pub(crate) dependencies: Vec<ScalarRef<SP>>,
}

#[derive_where(Debug, Clone)]
pub(crate) enum ScalarKind<SP: SessionParameters> {
    /// `public-data` leaf.
    PublicInput { name: String },
    /// `sf(s...) -> s`; the class of the function is recorded in `function`.
    Compute {
        name: String,
        function: ScalarFunction<SP>,
        args: Vec<ScalarRef<SP>>,
    },
}

impl<SP: SessionParameters> ScalarKind<SP> {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::PublicInput { name } | Self::Compute { name, .. } => name,
        }
    }
}
