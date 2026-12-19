//! The type-erased graph: what the typed nodes are made of, and what the graph processing will work with.
//!
//! Nothing here knows about failure classes; those only exist at the type level, in the typed nodes.

use alloc::{boxed::Box, collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicUsize, Ordering},
};

use derive_where::derive_where;
use serde::{Deserialize, Serialize};

use super::{
    entities::{Erasable, FullName, PartyGroup, RuntimeError, SerdeAdapter, SessionParameters, Value},
    erased::{MappingFunction, ScalarFunction},
    values::{MakeCollected, MakeMerged},
};

/// A shared reference to a type-erased node.
///
/// This is the only internal type that appears in (sealed) trait signatures, so it is `pub`,
/// but it lives in a private module and is not re-exported, so users cannot name it.
/// Its field is private, which keeps `InnerNode` itself `pub(crate)`.
#[derive_where(Debug, Clone)]
pub struct NodeRef<SP: SessionParameters>(Arc<InnerNode<SP>>);

/// The creation counter of the nodes (see [`InnerNode::seq`]).
static NEXT_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Returns the sequence number the next created node will get.
pub(crate) fn next_seq() -> usize {
    NEXT_SEQ.load(Ordering::Relaxed)
}

impl<SP: SessionParameters> NodeRef<SP> {
    pub(crate) fn new(name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        Self::new_with_prefix(Vec::new(), name, kind)
    }

    pub(crate) fn new_with_prefix(prefix: Vec<String>, name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        let name = name.into();
        debug_assert!(
            kind.has_valid_args(),
            "Node `{name}` ({kind:?}) was created with arguments of unexpected shapes"
        );
        let guard = kind.guard();
        Self(Arc::new(InnerNode {
            seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
            prefix,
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
    /// The creation order of the node: nodes created later have larger numbers.
    ///
    /// Used by [`with_prefix`](super::with_prefix) to tell the nodes created inside it from the ones created before.
    pub(crate) seq: usize,
    /// The prefixes added by [`with_prefix`](super::with_prefix), outermost first.
    pub(crate) prefix: Vec<String>,
    /// The name given when the node was created (for derived nodes, with a decoration such as `collected|`).
    pub(crate) name: String,
    pub(crate) kind: NodeKind<SP>,
    /// Scalar and `sent` nodes.
    pub(crate) dependencies: Vec<NodeRef<SP>>,
    /// The fork outputs that must be created for this node to be computed (see [`Guard`]).
    pub(crate) guard: Guard,
}

impl<SP: SessionParameters> InnerNode<SP> {
    /// The name with the prefixes.
    pub(crate) fn full_name(&self) -> FullName {
        FullName::from_parts(&self.prefix, &self.name)
    }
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
    /// The prefixes added by [`with_prefix`](super::with_prefix), outermost first.
    pub(crate) prefix: Vec<String>,
    pub(crate) name: String,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
}

impl<SP: SessionParameters> Label<SP> {
    pub(crate) fn new<T: Erasable + Serialize + for<'de> Deserialize<'de>>(name: &str) -> Self {
        Self {
            prefix: Vec::new(),
            name: name.into(),
            serde_adapter: SerdeAdapter::new::<T>(),
        }
    }

    /// The label with the prefixes (as it appears in the message metadata).
    pub(crate) fn full_name(&self) -> FullName {
        FullName::from_parts(&self.prefix, &self.name)
    }

    fn with_prefix(&self, prefix: &str) -> Self {
        Self {
            prefix: prefixed(prefix, &self.prefix),
            name: self.name.clone(),
            serde_adapter: self.serde_adapter.clone(),
        }
    }
}

impl<SP: SessionParameters> fmt::Display for Label<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.full_name())
    }
}

/// Adds `prefix` as the outermost one.
pub(crate) fn prefixed(prefix: &str, existing: &[String]) -> Vec<String> {
    let mut result = Vec::with_capacity(existing.len().saturating_add(1));
    result.push(prefix.into());
    result.extend(existing.iter().cloned());
    result
}

/// The user-facing node kinds from the formalism.
///
/// Their expansion into the internal nodes (described in `inner_workings.md`) is left to the graph processing.
#[derive_where(Debug)]
pub(crate) enum NodeKind<SP: SessionParameters> {
    /// `public-data` leaf (`s`), with its value known at build time.
    PublicInput { value: Value },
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
    Merge {
        left: NodeRef<SP>,
        right: NodeRef<SP>,
        /// Assembles the value from the value of the computed argument.
        make: MakeMerged,
    },
    /// `collect(m, Q) -> s`
    Collect {
        arg: NodeRef<SP>,
        /// Distinguishes the slots of several `collect` nodes with the same argument.
        disambiguator: Option<String>,
        /// Assembles the value from the collected entries.
        make: MakeCollected<SP>,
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
    /// The part of `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`
    /// shared by all the collections of the same forwarded messages: receiving the messages labeled `L_forwarded`
    /// and checking their authenticity. The entry `b` is what `b` forwarded to us (blame for a failure is on `b`).
    ///
    /// Not visible to the user: only used as the argument of [`NodeKind::CollectForwarded`].
    ReceiveForwarded {
        label: Label<SP>,
        /// The label of the original messages, with the (de)serializer for their values.
        original_label: Label<SP>,
        senders: BTreeSet<SP::Verifier>,
    },
    /// The rest of `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`:
    /// collecting the forwarded messages from a quorum of forwarders and rearranging them by the original sender.
    CollectForwarded {
        arg: NodeRef<SP>,
        /// Distinguishes the slots of several collections of the same forwarded messages.
        disambiguator: Option<String>,
        forwarders: Box<dyn PartyGroup<SP::Verifier>>,
        /// Assembles the value of an entry from the deserialized values (keyed by the forwarder).
        make: MakeCollected<SP>,
    },
    /// `first-of(d, d) -> sent`: available as soon as either of the two dependencies is.
    FirstOf { left: NodeRef<SP>, right: NodeRef<SP> },
}

impl<SP: SessionParameters> NodeKind<SP> {
    pub(crate) fn shape(&self) -> Shape {
        match self {
            Self::PublicInput { .. }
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
            | Self::ReceiveForwarded { .. }
            | Self::CollectForwarded { .. } => Shape::Mapping,
            Self::ReceiveForwardable { .. } => Shape::Forwardable,
            Self::SendBroadcast { .. }
            | Self::SendDirect { .. }
            | Self::SendForwarded { .. }
            | Self::FirstOf { .. } => Shape::Sent,
        }
    }

    /// Checks that the arguments have the shapes this kind expects.
    ///
    /// The public API enforces this with types; this is a backstop against bugs in the crate's own constructors.
    pub(crate) fn has_valid_args(&self) -> bool {
        let shape = |arg: &NodeRef<SP>| arg.node().kind.shape();
        let is_rng = |arg: &NodeRef<SP>| matches!(arg.node().kind, Self::Rng);
        match self {
            Self::PublicInput { .. }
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
            Self::Merge { left, right, .. } => {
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
            Self::CollectForwarded { arg, .. } => matches!(arg.node().kind, Self::ReceiveForwarded { .. }),
            Self::FirstOf { left, right } => [left, right].iter().all(|arg| {
                matches!(shape(arg), Shape::Scalar | Shape::Sent)
                    && !is_rng(arg)
                    && !matches!(arg.node().kind, Self::Fork { .. })
            }),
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
            Self::Merge { left, right, .. } | Self::FirstOf { left, right } => {
                left.node().guard.intersection(&right.node().guard).copied().collect()
            }
            _ => self
                .args()
                .into_iter()
                .flat_map(|arg| arg.node().guard.iter().copied())
                .collect(),
        }
    }

    /// A copy of this kind with the argument nodes replaced by `map` and the message labels prefixed with `prefix`.
    pub(crate) fn rebuilt(&self, prefix: &str, map: &impl Fn(&NodeRef<SP>) -> NodeRef<SP>) -> Self {
        match self {
            Self::PublicInput { value } => Self::PublicInput { value: value.clone() },
            Self::SecretInput => Self::SecretInput,
            Self::Rng => Self::Rng,
            Self::ComputeScalar { function, args } => Self::ComputeScalar {
                function: function.clone(),
                args: args.iter().map(map).collect(),
            },
            Self::ComputeMapping { function, args } => Self::ComputeMapping {
                function: function.clone(),
                args: args.iter().map(map).collect(),
            },
            Self::Fork { function, args } => Self::Fork {
                function: function.clone(),
                args: args.iter().map(map).collect(),
            },
            Self::ForkOutput { fork, side } => Self::ForkOutput {
                fork: map(fork),
                side: *side,
            },
            Self::Merge { left, right, make } => Self::Merge {
                left: map(left),
                right: map(right),
                make: *make,
            },
            Self::Collect {
                arg,
                disambiguator,
                make,
                group,
            } => Self::Collect {
                arg: map(arg),
                disambiguator: disambiguator.clone(),
                make: *make,
                group: group.clone_box(),
            },
            Self::SendBroadcast {
                label,
                arg,
                destinations,
            } => Self::SendBroadcast {
                label: label.with_prefix(prefix),
                arg: map(arg),
                destinations: destinations.clone(),
            },
            Self::SendDirect {
                label,
                arg,
                destinations,
            } => Self::SendDirect {
                label: label.with_prefix(prefix),
                arg: map(arg),
                destinations: destinations.clone(),
            },
            Self::ReceiveBroadcast { label } => Self::ReceiveBroadcast {
                label: label.with_prefix(prefix),
            },
            Self::ReceiveDirect { label } => Self::ReceiveDirect {
                label: label.with_prefix(prefix),
            },
            Self::ReceiveForwardable { label } => Self::ReceiveForwardable {
                label: label.with_prefix(prefix),
            },
            Self::UnpackForwardable { arg } => Self::UnpackForwardable { arg: map(arg) },
            Self::SendForwarded {
                label,
                arg,
                senders,
                destinations,
            } => Self::SendForwarded {
                label: label.with_prefix(prefix),
                arg: map(arg),
                senders: senders.clone(),
                destinations: destinations.clone(),
            },
            Self::ReceiveForwarded {
                label,
                original_label,
                senders,
            } => Self::ReceiveForwarded {
                label: label.with_prefix(prefix),
                original_label: original_label.with_prefix(prefix),
                senders: senders.clone(),
            },
            Self::CollectForwarded {
                arg,
                disambiguator,
                forwarders,
                make,
            } => Self::CollectForwarded {
                arg: map(arg),
                disambiguator: disambiguator.clone(),
                forwarders: forwarders.clone_box(),
                make: *make,
            },
            Self::FirstOf { left, right } => Self::FirstOf {
                left: map(left),
                right: map(right),
            },
        }
    }

    /// The nodes whose values are used to compute this one (not including dependencies).
    pub(crate) fn args(&self) -> Vec<&NodeRef<SP>> {
        match self {
            Self::PublicInput { .. }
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
            Self::Merge { left, right, .. } | Self::FirstOf { left, right } => vec![left, right],
            Self::Collect { arg, .. }
            | Self::CollectForwarded { arg, .. }
            | Self::SendBroadcast { arg, .. }
            | Self::SendDirect { arg, .. }
            | Self::UnpackForwardable { arg }
            | Self::SendForwarded { arg, .. } => vec![arg],
        }
    }
}
