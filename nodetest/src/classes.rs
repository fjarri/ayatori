//! Failure classes of nodes.
//!
//! Every node the user gets is wrapped in [`Node`], parametrized by a class marker:
//! - [`Pub`] (`pub`, public);
//! - [`Prov`] (`prov`, provable);
//! - [`Opq`] (`opq`, opaque: provable but not reproducible;
//!   e.g. depending on secret data or on messages from several parties);
//! - [`Att`] (`att`, attributable) or [`Unatt`] (`unatt`, unattributable).
//!
//! The wrapped node cannot be extracted, `Node` can only be created by the constructors
//! in this crate, and all the class traits are sealed, so the class of a node cannot be forged.
//!
//! The classes are ordered `Pub > Prov > Opq > Att > Unatt`.
//! Functions on classes are defined as traits:
//! - [`WeakensTo`] encodes the class order
//!   (it is used for casts and to accept arguments of stronger classes);
//! - [`WithDependency`] gives the class of a node after adding a dependency;
//! - [`Fail`] is the failure part of a class (used for `sent` nodes);
//! - [`Collected`] is the class of a `collect` result;
//! - [`Weakest`] is the weakest of two classes (used for `merge`).

use core::marker::PhantomData;

use derive_where::derive_where;

use crate::{
    entities::{RuntimeError, SessionParameters},
    nodes::{Mapping, NodeRef, Scalar, Sent},
    sealed,
};

/// A failure class marker.
pub trait Class: sealed::Class + 'static {}

/// The class of nodes computed from public data only (`pub`).
///
/// No failure can occur in the subgraph (a failure of a function of public data is a misconfiguration,
/// that is a runtime error), and the value is reproducible.
#[derive(Debug, Clone, Copy)]
pub struct Pub;

/// The class of provable nodes (`prov`).
///
/// Every failure in the subgraph can be attributed to a specific party with evidence that a third party
/// can verify, and the value is reproducible from the public data and the messages of a single party.
#[derive(Debug, Clone, Copy)]
pub struct Prov;

/// The class of opaque nodes (`opq`): provable, but not reproducible.
///
/// The value depends on secret data or on messages from more than one party (e.g. a `collect` result).
///
/// Every failure in the subgraph is provable, but a verifier cannot recompute the value,
/// so anything fallible built on top of it is no longer provable.
#[derive(Debug, Clone, Copy)]
pub struct Opq;

/// The class of nodes whose subgraph can only fail in a way attributable to a specific party (`att`).
#[derive(Debug, Clone, Copy)]
pub struct Att;

/// The class of nodes whose subgraph can fail in a way that cannot be attributed to a specific party (`unatt`).
#[derive(Debug, Clone, Copy)]
pub struct Unatt;

impl sealed::Class for Pub {}
impl sealed::Class for Prov {}
impl sealed::Class for Opq {}
impl sealed::Class for Att {}
impl sealed::Class for Unatt {}

impl Class for Pub {}
impl Class for Prov {}
impl Class for Opq {}
impl Class for Att {}
impl Class for Unatt {}

/// `Self` promises at least as much as `T` (that is, `Self` is `T` or a stronger class).
pub trait WeakensTo<T: Class>: Class + sealed::WeakensTo<T> {}

macro_rules! impl_weakens_to {
    ($class:ident: $($target:ident),+) => {
        $(
            impl sealed::WeakensTo<$target> for $class {}
            impl WeakensTo<$target> for $class {}
        )+
    };
}

impl_weakens_to!(Pub: Pub, Prov, Opq, Att, Unatt);
impl_weakens_to!(Prov: Prov, Opq, Att, Unatt);
impl_weakens_to!(Opq: Opq, Att, Unatt);
impl_weakens_to!(Att: Att, Unatt);
impl_weakens_to!(Unatt: Unatt);

/// The failure part of a class: the class with reproducibility forgotten.
///
/// `fail(opq) = prov`, and `fail(c) = c` for other classes.
/// This is the class of a `sent` node, whose value (or rather, its absence) is always reproducible.
pub trait Fail: Class + sealed::Fail {
    /// The resulting class.
    type Output: Class;
}

macro_rules! impl_fail {
    ($class:ident => $output:ident) => {
        impl sealed::Fail for $class {}
        impl Fail for $class {
            type Output = $output;
        }
    };
}

impl_fail!(Pub => Pub);
impl_fail!(Prov => Prov);
impl_fail!(Opq => Prov);
impl_fail!(Att => Att);
impl_fail!(Unatt => Unatt);

/// The class of the result of `collect`, given the class of the collected mapping.
///
/// `collect` does not fail, but its value depends on messages from several parties,
/// so it is not reproducible: `collected(prov) = opq`, and `collected(c) = c` for other classes.
pub trait Collected: Class + sealed::Collected {
    /// The resulting class.
    type Output: Class;
}

macro_rules! impl_collected {
    ($class:ident => $output:ident) => {
        impl sealed::Collected for $class {}
        impl Collected for $class {
            type Output = $output;
        }
    };
}

impl_collected!(Pub => Pub);
impl_collected!(Prov => Opq);
impl_collected!(Opq => Opq);
impl_collected!(Att => Att);
impl_collected!(Unatt => Unatt);

/// The weakest of `Self` and `O`.
pub trait Weakest<O: Class>: Class + sealed::Weakest<O> {
    /// The resulting class.
    type Output: Class;
}

macro_rules! impl_weakest {
    ($class:ident, $other:ident => $output:ident) => {
        impl sealed::Weakest<$other> for $class {}
        impl Weakest<$other> for $class {
            type Output = $output;
        }
    };
}

impl_weakest!(Pub, Pub => Pub);
impl_weakest!(Pub, Prov => Prov);
impl_weakest!(Pub, Opq => Opq);
impl_weakest!(Pub, Att => Att);
impl_weakest!(Pub, Unatt => Unatt);

impl_weakest!(Prov, Pub => Prov);
impl_weakest!(Prov, Prov => Prov);
impl_weakest!(Prov, Opq => Opq);
impl_weakest!(Prov, Att => Att);
impl_weakest!(Prov, Unatt => Unatt);

impl_weakest!(Opq, Pub => Opq);
impl_weakest!(Opq, Prov => Opq);
impl_weakest!(Opq, Opq => Opq);
impl_weakest!(Opq, Att => Att);
impl_weakest!(Opq, Unatt => Unatt);

impl_weakest!(Att, Pub => Att);
impl_weakest!(Att, Prov => Att);
impl_weakest!(Att, Opq => Att);
impl_weakest!(Att, Att => Att);
impl_weakest!(Att, Unatt => Unatt);

impl_weakest!(Unatt, Pub => Unatt);
impl_weakest!(Unatt, Prov => Unatt);
impl_weakest!(Unatt, Opq => Unatt);
impl_weakest!(Unatt, Att => Unatt);
impl_weakest!(Unatt, Unatt => Unatt);

/// The class of a node that has a dependency of class `D`.
///
/// A dependency can only prevent a node from being computed, so the result is `Output = weakest(Self, fail(D))`.
pub trait WithDependency<D: Class>: Class + sealed::WithDependency<D> {
    /// The resulting class.
    type Output: Class;
}

/// `impl_with_dependency!(A, B => C)` means
/// "a node of class A with a dependency of class B becomes a node of class C",
/// where A, B, and C are provability classes.
/// Or, in the formalism terms, `C = weakest(A, fail(B))`.
macro_rules! impl_with_dependency {
    ($class:ident, $dep:ident => $output:ident) => {
        impl sealed::WithDependency<$dep> for $class {}
        impl WithDependency<$dep> for $class {
            type Output = $output;
        }
    };
}

impl_with_dependency!(Pub, Pub => Pub);
impl_with_dependency!(Pub, Prov => Prov);
impl_with_dependency!(Pub, Opq => Prov); // fail(opq) = prov
impl_with_dependency!(Pub, Att => Att);
impl_with_dependency!(Pub, Unatt => Unatt);

impl_with_dependency!(Prov, Pub => Prov);
impl_with_dependency!(Prov, Prov => Prov);
impl_with_dependency!(Prov, Opq => Prov); // fail(opq) = prov
impl_with_dependency!(Prov, Att => Att);
impl_with_dependency!(Prov, Unatt => Unatt);

impl_with_dependency!(Opq, Pub => Opq);
impl_with_dependency!(Opq, Prov => Opq);
impl_with_dependency!(Opq, Opq => Opq);
impl_with_dependency!(Opq, Att => Att);
impl_with_dependency!(Opq, Unatt => Unatt);

impl_with_dependency!(Att, Pub => Att);
impl_with_dependency!(Att, Prov => Att);
impl_with_dependency!(Att, Opq => Att);
impl_with_dependency!(Att, Att => Att);
impl_with_dependency!(Att, Unatt => Unatt);

impl_with_dependency!(Unatt, Pub => Unatt);
impl_with_dependency!(Unatt, Prov => Unatt);
impl_with_dependency!(Unatt, Opq => Unatt);
impl_with_dependency!(Unatt, Att => Unatt);
impl_with_dependency!(Unatt, Unatt => Unatt);

/// A node `N` of class `C`.
#[derive_where(Debug; N)]
pub struct Node<C: Class, N> {
    pub(crate) node: N,
    class: PhantomData<C>,
}

/// A public node.
pub type Public<N> = Node<Pub, N>;

/// A provable node.
pub type Provable<N> = Node<Prov, N>;

/// An opaque node: provable, but not reproducible.
pub type Opaque<N> = Node<Opq, N>;

/// An attributable node.
pub type Attributable<N> = Node<Att, N>;

/// An unattributable node.
pub type Unattributable<N> = Node<Unatt, N>;

impl<C: Class, N> Node<C, N> {
    pub(crate) fn new(node: N) -> Self {
        Self {
            node,
            class: PhantomData,
        }
    }

    /// Casts to a weaker (or the same) class.
    pub fn cast<T: Class>(self) -> Node<T, N>
    where
        C: WeakensTo<T>,
    {
        Node::new(self.node)
    }

    /// Casts to [`Att`].
    pub fn into_attributable(self) -> Attributable<N>
    where
        C: WeakensTo<Att>,
    {
        self.cast()
    }

    /// Casts to [`Unatt`].
    pub fn into_unattributable(self) -> Unattributable<N> {
        Node::new(self.node)
    }
}

/// A node type that can be used as a dependency: a scalar or a `sent` node.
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

/// A node type that can have dependencies: a scalar, a mapping, or a `sent` node.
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
