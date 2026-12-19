//! The type-erased graph: what the typed nodes are made of, and what the graph processing will work with.
//!
//! Nothing here knows about failure classes; those only exist at the type level, in the typed nodes.

use alloc::{boxed::Box, collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec};
use core::fmt;

use derive_where::derive_where;
use serde::{Deserialize, Serialize};

use super::{
    entities::{Erasable, PartyGroup, RuntimeError, SerdeAdapter, SessionParameters},
    erased::{MappingFunction, ScalarFunction},
};

/// A shared reference to a type-erased node.
///
/// This is the only internal type that appears in (sealed) trait signatures, so it is `pub`,
/// but it lives in a private module and is not re-exported, so users cannot name it.
/// Its field is private, which keeps `InnerNode` itself `pub(crate)`.
#[derive_where(Debug, Clone)]
pub struct NodeRef<SP: SessionParameters>(Arc<InnerNode<SP>>);

impl<SP: SessionParameters> NodeRef<SP> {
    pub(crate) fn new(name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        let name = name.into();
        debug_assert!(
            kind.has_valid_args(),
            "Node `{name}` ({kind:?}) was created with arguments of unexpected shapes"
        );
        let guard = kind.guard();
        Self(Arc::new(InnerNode {
            name,
            kind,
            dependencies: Vec::new(),
            guard,
        }))
    }

    pub(crate) fn node(&self) -> &InnerNode<SP> {
        &self.0
    }

    /// Identifies the node: two references are equal if they point to the same node.
    pub(crate) fn id(&self) -> usize {
        Arc::as_ptr(&self.0).addr()
    }

    /// Adds a dependency to a node that has not been used anywhere yet.
    ///
    /// If the node is already referenced by other nodes (as an argument or a dependency),
    /// adding a dependency would require cloning it, which would create two nodes with the same slot name,
    /// and the existing references would not see the dependency. So this is an error instead.
    pub(crate) fn with_dependency(self, dependency: Self) -> Result<Self, RuntimeError> {
        let mut node = Arc::try_unwrap(self.0).map_err(|node| {
            RuntimeError::new(format!(
                "Cannot add a dependency to node `{}`: it is already used by other nodes. \
                Dependencies must be added right after the node is created.",
                node.name
            ))
        })?;
        debug_assert!(
            matches!(dependency.node().kind.shape(), Shape::Scalar | Shape::Sent)
                && !matches!(dependency.node().kind, NodeKind::Rng),
            "Node `{}` cannot be a dependency",
            dependency.node().name
        );
        node.guard.extend(dependency.node().guard.iter().copied());
        node.dependencies.push(dependency);
        Ok(Self(Arc::new(node)))
    }
}

#[derive_where(Debug)]
pub(crate) struct InnerNode<SP: SessionParameters> {
    /// The slot name (displayed form; will become a proper tag).
    pub(crate) name: String,
    pub(crate) kind: NodeKind<SP>,
    /// Scalar and `sent` nodes.
    pub(crate) dependencies: Vec<NodeRef<SP>>,
    /// The fork outputs that must be created for this node to be computed (see [`Guard`]).
    pub(crate) guard: Guard,
}

/// One of the two outputs of a fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Side {
    Left,
    Right,
}

impl Side {
    pub(crate) fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// The set of fork outputs `(fork node ID, side)` that a node is guaranteed to need:
/// if the node is computed, all of these outputs were created.
///
/// - a fork output adds itself to the guard of the fork;
/// - a `merge` needs only one of its arguments, so it gets the intersection of their guards;
/// - any other node needs all of its arguments and dependencies, so it gets the union of their guards.
///
/// Two nodes are mutually exclusive if one's guard contains `(F, Left)` and the other's contains `(F, Right)`
/// for some fork `F`: since a fork creates only one of its outputs, at most one of the nodes can be computed.
pub(crate) type Guard = BTreeSet<(usize, Side)>;

/// Returns `true` if `a` and `b` can never both be computed.
pub(crate) fn mutually_exclusive<SP: SessionParameters>(a: &NodeRef<SP>, b: &NodeRef<SP>) -> bool {
    let b_guard = &b.node().guard;
    a.node()
        .guard
        .iter()
        .any(|(fork, side)| b_guard.contains(&(*fork, side.opposite())))
}

/// The shape of a node's value, as in the formalism (`s`, `m`, `fwd`, `sent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    Scalar,
    Mapping,
    Forwardable,
    Sent,
}

/// A message label `L` along with the (de)serializer for the message's value.
#[derive_where(Debug, Clone)]
pub(crate) struct Label<SP: SessionParameters> {
    pub(crate) name: String,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
}

impl<SP: SessionParameters> Label<SP> {
    pub(crate) fn new<T: Erasable + Serialize + for<'de> Deserialize<'de>>(name: &str) -> Self {
        Self {
            name: name.into(),
            serde_adapter: SerdeAdapter::new::<T>(),
        }
    }
}

impl<SP: SessionParameters> fmt::Display for Label<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

/// The user-facing node kinds from the formalism.
///
/// Their expansion into the internal nodes (described in `inner_workings.md`) is left to the graph processing.
#[derive_where(Debug)]
pub(crate) enum NodeKind<SP: SessionParameters> {
    /// `public-data` leaf (`s`).
    PublicInput,
    /// `secret-data` leaf (`s`).
    SecretInput,
    /// The session's RNG source (a `secret-data` leaf); its stored value is an `RngSource`.
    Rng,
    /// `sf(s...) -> s`; the kind of the function is recorded in `function`.
    ComputeScalar {
        function: ScalarFunction<SP>,
        args: Vec<NodeRef<SP>>,
    },
    /// `mf(s..., m...) -> m`; the kind of the function is recorded in `function`.
    ComputeMapping {
        function: MappingFunction<SP>,
        args: Vec<NodeRef<SP>>,
    },
    /// The function part of `left | right = fork(s...)`; its value is `Either<Value, Value>`.
    ///
    /// Exposed to the user as [`Fork`], which can only get dependencies and be split into its two
    /// [`NodeKind::ForkOutput`] nodes.
    Fork {
        function: ScalarFunction<SP>,
        args: Vec<NodeRef<SP>>,
    },
    /// One of the outputs of a fork; only created if the fork's function returned this side.
    ForkOutput { fork: NodeRef<SP>, side: Side },
    /// `merge(s, s) -> s` or `merge(sent, sent) -> sent`.
    Merge { left: NodeRef<SP>, right: NodeRef<SP> },
    /// `collect(m, Q) -> s`
    Collect {
        arg: NodeRef<SP>,
        /// Distinguishes the slots of several `collect` nodes with the same argument.
        disambiguator: Option<String>,
        group: Box<dyn PartyGroup<SP::Verifier>>,
    },
    /// `send-broadcast-message(L, s, P) -> sent`
    SendBroadcast {
        label: Label<SP>,
        arg: NodeRef<SP>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `send-direct-message(L, m, P) -> sent`
    SendDirect {
        label: Label<SP>,
        arg: NodeRef<SP>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `receive-broadcast-message(L) -> m`
    ReceiveBroadcast { label: Label<SP> },
    /// `receive-direct-message(L) -> m`
    ReceiveDirect { label: Label<SP> },
    /// `receive-forwardable(L) -> fwd`
    ReceiveForwardable { label: Label<SP> },
    /// `unpack-forwardable(fwd) -> m`
    UnpackForwardable { arg: NodeRef<SP> },
    /// `send-forwarded(L_forwarded, fwd, P_senders, P_destinations) -> sent`
    SendForwarded {
        label: Label<SP>,
        arg: NodeRef<SP>,
        senders: BTreeSet<SP::Verifier>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`
    ReceiveForwarded {
        label: Label<SP>,
        original_label: String,
        senders: BTreeSet<SP::Verifier>,
        forwarders: Box<dyn PartyGroup<SP::Verifier>>,
    },
}

impl<SP: SessionParameters> NodeKind<SP> {
    pub(crate) fn shape(&self) -> Shape {
        match self {
            Self::PublicInput
            | Self::SecretInput
            | Self::Rng
            | Self::ComputeScalar { .. }
            | Self::Fork { .. }
            | Self::ForkOutput { .. }
            | Self::Collect { .. } => Shape::Scalar,
            Self::Merge { left, .. } => left.node().kind.shape(),
            Self::ComputeMapping { .. }
            | Self::ReceiveBroadcast { .. }
            | Self::ReceiveDirect { .. }
            | Self::UnpackForwardable { .. }
            | Self::ReceiveForwarded { .. } => Shape::Mapping,
            Self::ReceiveForwardable { .. } => Shape::Forwardable,
            Self::SendBroadcast { .. } | Self::SendDirect { .. } | Self::SendForwarded { .. } => Shape::Sent,
        }
    }

    /// Checks that the arguments have the shapes this kind expects.
    ///
    /// The public API enforces this with types; this is a backstop against bugs in the crate's own constructors.
    pub(crate) fn has_valid_args(&self) -> bool {
        let shape = |arg: &NodeRef<SP>| arg.node().kind.shape();
        let is_rng = |arg: &NodeRef<SP>| matches!(arg.node().kind, Self::Rng);
        match self {
            Self::PublicInput
            | Self::SecretInput
            | Self::Rng
            | Self::ReceiveBroadcast { .. }
            | Self::ReceiveDirect { .. }
            | Self::ReceiveForwardable { .. }
            | Self::ReceiveForwarded { .. } => true,
            Self::ComputeScalar { args, .. } | Self::Fork { args, .. } => {
                args.iter().all(|arg| shape(arg) == Shape::Scalar)
            }
            Self::ForkOutput { fork, .. } => matches!(fork.node().kind, Self::Fork { .. }),
            Self::Merge { left, right } => {
                shape(left) == shape(right)
                    && matches!(shape(left), Shape::Scalar | Shape::Sent)
                    && !is_rng(left)
                    && !is_rng(right)
                    && !matches!(left.node().kind, Self::Fork { .. })
                    && !matches!(right.node().kind, Self::Fork { .. })
            }
            Self::ComputeMapping { args, .. } => args
                .iter()
                .all(|arg| matches!(shape(arg), Shape::Scalar | Shape::Mapping)),
            Self::Collect { arg, .. } | Self::SendDirect { arg, .. } => shape(arg) == Shape::Mapping,
            Self::SendBroadcast { arg, .. } => shape(arg) == Shape::Scalar && !is_rng(arg),
            Self::UnpackForwardable { arg } | Self::SendForwarded { arg, .. } => shape(arg) == Shape::Forwardable,
        }
    }

    /// The guard of a node of this kind without dependencies (see [`Guard`]).
    fn guard(&self) -> Guard {
        match self {
            Self::ForkOutput { fork, side } => {
                let mut guard = fork.node().guard.clone();
                guard.insert((fork.id(), *side));
                guard
            }
            Self::Merge { left, right } => left.node().guard.intersection(&right.node().guard).copied().collect(),
            _ => self
                .args()
                .into_iter()
                .flat_map(|arg| arg.node().guard.iter().copied())
                .collect(),
        }
    }

    /// The nodes whose values are used to compute this one (not including dependencies).
    pub(crate) fn args(&self) -> Vec<&NodeRef<SP>> {
        match self {
            Self::PublicInput
            | Self::SecretInput
            | Self::Rng
            | Self::ReceiveBroadcast { .. }
            | Self::ReceiveDirect { .. }
            | Self::ReceiveForwardable { .. }
            | Self::ReceiveForwarded { .. } => Vec::new(),
            Self::ComputeScalar { args, .. } | Self::ComputeMapping { args, .. } | Self::Fork { args, .. } => {
                args.iter().collect()
            }
            Self::ForkOutput { fork, .. } => vec![fork],
            Self::Merge { left, right } => vec![left, right],
            Self::Collect { arg, .. }
            | Self::SendBroadcast { arg, .. }
            | Self::SendDirect { arg, .. }
            | Self::UnpackForwardable { arg }
            | Self::SendForwarded { arg, .. } => vec![arg],
        }
    }
}
