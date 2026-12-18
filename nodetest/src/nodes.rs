//! Node types and their internal representation.

use alloc::{boxed::Box, collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec};
use core::{fmt, marker::PhantomData};

use derive_where::derive_where;

use crate::{
    classes::{Class, WeakensTo, WithDependency},
    entities::{PartyGroup, RuntimeError, SessionParameters},
    functions::{CallContext, MappingFunction, ScalarFunction},
    sealed,
};

/// A node `N` of class `C`.
#[derive_where(Debug; N)]
pub struct Node<C: Class, N> {
    pub(crate) node: N,
    class: PhantomData<C>,
}

impl<C: Class, N> Node<C, N> {
    pub(crate) fn new(node: N) -> Self {
        Self {
            node,
            class: PhantomData,
        }
    }

    /// Casts to a weaker (or the same) class.
    pub fn weaken_to<T: Class>(self) -> Node<T, N>
    where
        C: WeakensTo<T>,
    {
        Node::new(self.node)
    }
}

/// A node type that can be used as a dependency.
pub trait DependencyNode<SP: SessionParameters>: sealed::DependencyNode<SP> {}

impl<SP: SessionParameters, T> sealed::DependencyNode<SP> for Scalar<SP, T> {
    fn dependency_ref(&self) -> NodeRef<SP> {
        self.node.clone()
    }
}

impl<SP: SessionParameters, T> DependencyNode<SP> for Scalar<SP, T> {}

impl<SP: SessionParameters> sealed::DependencyNode<SP> for Sent<SP> {
    fn dependency_ref(&self) -> NodeRef<SP> {
        self.node.clone()
    }
}

impl<SP: SessionParameters> DependencyNode<SP> for Sent<SP> {}

/// A node type that can have dependencies.
pub trait Dependent: sealed::Dependent<Self::Params> {
    /// The session parameters of the node.
    type Params: SessionParameters;
}

impl<SP: SessionParameters, T> sealed::Dependent<SP> for Scalar<SP, T> {
    fn with_dependency(self, dependency: NodeRef<SP>) -> Result<Self, RuntimeError> {
        self.node.with_dependency(dependency).map(Self::from_node)
    }
}

impl<SP: SessionParameters, T> Dependent for Scalar<SP, T> {
    type Params = SP;
}

impl<SP: SessionParameters, T> sealed::Dependent<SP> for Mapping<SP, T> {
    fn with_dependency(self, dependency: NodeRef<SP>) -> Result<Self, RuntimeError> {
        self.node.with_dependency(dependency).map(Self::from_node)
    }
}

impl<SP: SessionParameters, T> Dependent for Mapping<SP, T> {
    type Params = SP;
}

impl<SP: SessionParameters> sealed::Dependent<SP> for Sent<SP> {
    fn with_dependency(self, dependency: NodeRef<SP>) -> Result<Self, RuntimeError> {
        self.node.with_dependency(dependency).map(|node| Self { node })
    }
}

impl<SP: SessionParameters> Dependent for Sent<SP> {
    type Params = SP;
}

impl<SP: SessionParameters, L, R> sealed::Dependent<SP> for Fork<SP, L, R> {
    fn with_dependency(self, dependency: NodeRef<SP>) -> Result<Self, RuntimeError> {
        let Self {
            node,
            output_names,
            phantom,
        } = self;
        node.with_dependency(dependency).map(|node| Self {
            node,
            output_names,
            phantom,
        })
    }
}

impl<SP: SessionParameters, L, R> Dependent for Fork<SP, L, R> {
    type Params = SP;
}

impl<C: Class, N: Dependent> Node<C, N> {
    /// Adds a dependency: the node will not be computed until `dependency` is available.
    ///
    /// The resulting class is given by [`WithDependency`].
    ///
    /// Fails if the node is already used by other nodes (as an argument or a dependency):
    /// dependencies must be added before that, to avoid having several different nodes with the same output slot.
    pub fn when<D, M>(self, dependency: &Node<D, M>) -> Result<Node<C::Output, N>, RuntimeError>
    where
        D: Class,
        M: DependencyNode<N::Params>,
        C: WithDependency<D>,
    {
        sealed::Dependent::with_dependency(self.node, sealed::DependencyNode::dependency_ref(&dependency.node))
            .map(Node::new)
    }
}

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

/// A message label `L` along with the type of the message's value.
#[derive(Debug, Clone)]
pub(crate) struct Label {
    pub(crate) name: String,
    // TODO: a `SerdeAdapter` (its constructor is crate-private in `ayatori`).
    pub(crate) value_type: &'static str,
}

impl Label {
    pub(crate) fn new<T>(name: &str) -> Self {
        Self {
            name: name.into(),
            value_type: core::any::type_name::<T>(),
        }
    }
}

impl fmt::Display for Label {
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
    /// The session's RNG source (a `secret-data` leaf); its stored value is an [`RngSource`].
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
        group: Box<dyn PartyGroup<SP::Verifier>>,
    },
    /// `send-broadcast-message(L, s, P) -> sent`
    SendBroadcast {
        label: Label,
        arg: NodeRef<SP>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `send-direct-message(L, m, P) -> sent`
    SendDirect {
        label: Label,
        arg: NodeRef<SP>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `receive-broadcast-message(L) -> m`
    ReceiveBroadcast { label: Label },
    /// `receive-direct-message(L) -> m`
    ReceiveDirect { label: Label },
    /// `receive-forwardable(L) -> fwd`
    ReceiveForwardable { label: Label },
    /// `unpack-forwardable(fwd) -> m`
    UnpackForwardable { arg: NodeRef<SP> },
    /// `send-forwarded(L_forwarded, fwd, P_senders, P_destinations) -> sent`
    SendForwarded {
        label: Label,
        arg: NodeRef<SP>,
        senders: BTreeSet<SP::Verifier>,
        destinations: BTreeSet<SP::Verifier>,
    },
    /// `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`
    ReceiveForwarded {
        label: Label,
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

/// The session's RNG, as a graph node.
///
/// Used as a function argument, it gives the function a fresh `SP::Rng` for every call,
/// derived from the session's [`RngSource`]. It cannot be used as a dependency, collected or sent.
#[derive_where(Debug)]
pub struct Rng<SP: SessionParameters> {
    pub(crate) node: NodeRef<SP>,
}

impl<SP: SessionParameters> Rng<SP> {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            node: NodeRef::new(name, NodeKind::Rng),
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
    pub(crate) fn derive(&self, _context: &CallContext<SP>) -> Result<SP::Rng, RuntimeError> {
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
/// Never handed to the user bare: it is always wrapped in [`Node`](crate::Node) with a class marker.
#[derive_where(Debug)]
pub struct Scalar<SP: SessionParameters, T> {
    pub(crate) node: NodeRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Scalar<SP, T> {
    pub(crate) fn new(name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        Self::from_node(NodeRef::new(name, kind))
    }

    pub(crate) fn from_node(node: NodeRef<SP>) -> Self {
        Self {
            node,
            phantom: PhantomData,
        }
    }
}

/// A mapping node (`m`): a value of type `T` for every party ID, filled entry by entry.
///
/// Never handed to the user bare: it is always wrapped in [`Node`](crate::Node) with a class marker.
#[derive_where(Debug)]
pub struct Mapping<SP: SessionParameters, T> {
    pub(crate) node: NodeRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Mapping<SP, T> {
    pub(crate) fn new(name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        Self::from_node(NodeRef::new(name, kind))
    }

    pub(crate) fn from_node(node: NodeRef<SP>) -> Self {
        Self {
            node,
            phantom: PhantomData,
        }
    }
}

/// A forwardable node (`fwd`): received direct messages with values of type `T`,
/// kept along with their signatures so that they can be forwarded to other parties.
#[derive_where(Debug)]
pub struct Forwardable<SP: SessionParameters, T> {
    pub(crate) node: NodeRef<SP>,
    /// The `unpack-forwardable` node, created along with this one,
    /// so that unpacking several times gives the same node (and the same slot).
    pub(crate) unpacked: NodeRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Forwardable<SP, T> {
    pub(crate) fn new(label: Label) -> Self {
        let name = label.name.clone();
        let node = NodeRef::new(format!("signed-remote|{name}"), NodeKind::ReceiveForwardable { label });
        let unpacked = NodeRef::new(
            format!("received|{name}"),
            NodeKind::UnpackForwardable { arg: node.clone() },
        );
        Self {
            node,
            unpacked,
            phantom: PhantomData,
        }
    }
}

/// A `sent` node: the messages were handed over for sending. Can only be used as a dependency.
#[derive_where(Debug)]
pub struct Sent<SP: SessionParameters> {
    pub(crate) node: NodeRef<SP>,
}

impl<SP: SessionParameters> Sent<SP> {
    pub(crate) fn new(name: impl Into<String>, kind: NodeKind<SP>) -> Self {
        Self {
            node: NodeRef::new(name, kind),
        }
    }
}

/// The two outputs of a fork, both of class `C`.
pub type ForkOutputs<C, SP, L, R> = (Node<C, Scalar<SP, L>>, Node<C, Scalar<SP, R>>);

/// A fork (`left | right = fork(s...)`) whose outputs have not been taken yet.
///
/// Dependencies added to it with [`Node::when`] delay the fork function itself.
/// Its outputs are obtained with [`Node::outputs`].
#[derive_where(Debug)]
pub struct Fork<SP: SessionParameters, L, R> {
    pub(crate) node: NodeRef<SP>,
    output_names: [String; 2],
    phantom: PhantomData<fn() -> (L, R)>,
}

impl<SP: SessionParameters, L, R> Fork<SP, L, R> {
    pub(crate) fn new(names: [&str; 3], function: ScalarFunction<SP>, args: Vec<NodeRef<SP>>) -> Self {
        let [name, left_name, right_name] = names;
        Self {
            node: NodeRef::new(name, NodeKind::Fork { function, args }),
            output_names: [left_name.into(), right_name.into()],
            phantom: PhantomData,
        }
    }
}

impl<C: Class, SP: SessionParameters, L, R> Node<C, Fork<SP, L, R>> {
    /// Returns the two outputs of the fork; only one of them will be created.
    ///
    /// Takes `self`, so dependencies of the fork must be added before this.
    #[must_use]
    pub fn outputs(self) -> ForkOutputs<C, SP, L, R> {
        let Fork { node, output_names, .. } = self.node;
        let [left_name, right_name] = output_names;
        let left = Scalar::new(
            left_name,
            NodeKind::ForkOutput {
                fork: node.clone(),
                side: Side::Left,
            },
        );
        let right = Scalar::new(
            right_name,
            NodeKind::ForkOutput {
                fork: node,
                side: Side::Right,
            },
        );
        (Node::new(left), Node::new(right))
    }
}
