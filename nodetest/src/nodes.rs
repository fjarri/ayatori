//! Scalar nodes and their internal representation.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{fmt, marker::PhantomData};

use derive_where::derive_where;

use crate::{
    entities::{RuntimeError, SessionParameters},
    functions::{CallContext, ScalarFunction},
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

/// The session's RNG, as a graph node.
///
/// Used as a function argument, it gives the function a fresh `SP::Rng` for every call,
/// derived from the session's [`RngSource`]. It cannot be used as a dependency, collected or sent.
#[derive_where(Debug)]
pub struct Rng<SP: SessionParameters> {
    pub(crate) node: ScalarRef<SP>,
}

impl<SP: SessionParameters> Rng<SP> {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            node: ScalarRef::new(ScalarNode {
                kind: ScalarKind::Rng { name: name.into() },
                dependencies: Vec::new(),
            }),
        }
    }
}

/// The stored value of an [`Rng`] node: derives independent RNGs for individual function calls.
pub struct RngSource<SP: SessionParameters> {
    // TODO: a master seed, created from the RNG passed to the session.
    phantom: PhantomData<fn() -> SP>,
}

impl<SP: SessionParameters> RngSource<SP> {
    /// Derives an RNG for the call described by `context`.
    ///
    /// The derivation should be deterministic (from the master seed and the call's slot name and entry ID),
    /// so that the results do not depend on the order in which the calls are executed.
    // TODO: needs something like `SP::Rng: SeedableRng`, and a hash/KDF to derive child seeds.
    pub(crate) fn derive(&self, _context: &CallContext) -> Result<SP::Rng, RuntimeError> {
        todo!()
    }
}

impl<SP: SessionParameters> fmt::Debug for RngSource<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RngSource")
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
    /// The session's RNG source (a `secret-data` leaf); its stored value is an [`RngSource`].
    Rng { name: String },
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
            Self::PublicInput { name } | Self::Rng { name } | Self::Compute { name, .. } => name,
        }
    }
}
