//! Typed nodes: the class wrapper [`Node`], the node types it wraps, and the operations on them
//! that do not depend on function kinds (dependencies, fork outputs).

use alloc::{format, string::String, vec::Vec};
use core::marker::PhantomData;

use derive_where::derive_where;

use super::{
    classes::{Class, WeakensTo, WithDependency},
    entities::{RuntimeError, SessionParameters},
    erased::ScalarFunction,
    graph::{Label, NodeKind, NodeRef, Side},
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

/// The session's RNG, as a graph node.
///
/// Used as a function argument, it gives the function a fresh `SP::Rng` for every call,
/// derived from the RNG source stored in its slot. It cannot be used as a dependency, collected or sent.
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

/// A scalar node (`s`) whose value has type `T`.
///
/// Never handed to the user bare: it is always wrapped in [`Node`](super::Node) with a class marker.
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
/// Never handed to the user bare: it is always wrapped in [`Node`](super::Node) with a class marker.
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
    pub(crate) phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T> Forwardable<SP, T> {
    pub(crate) fn new(label: Label<SP>) -> Self {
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
