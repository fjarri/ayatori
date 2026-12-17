//! Failure classes of nodes.
//!
//! Every node the user gets is wrapped in [`Node`], parametrized by a class marker:
//! [`Pub`] (`pub`, public), [`Prov`] (`prov`, provable), [`Opq`] (`opq`, opaque: provable but not reproducible,
//! e.g. depending on secret data or on messages from several parties), [`Att`] (`att`, attributable) or [`Unatt`] (`unatt`, unattributable).
//!
//! The wrapped node cannot be extracted, `Node` can only be created by the constructors
//! in this crate, and all the class traits are sealed, so the class of a node cannot be forged.
//!
//! The classes are ordered `Pub > Prov > Opq > Att > Unatt`. [`AtLeast`] encodes this order
//! (it is used for casts and to accept arguments of stronger classes), and [`WithDependency`] gives
//! the class of a node after adding a dependency.

use core::marker::PhantomData;

use derive_where::derive_where;

use crate::{
    entities::{RuntimeError, SessionParameters},
    nodes::{Scalar, ScalarRef},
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

/// The class of nodes whose subgraph can fail in a way that cannot be attributed to a specific party.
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
pub trait AtLeast<T: Class>: Class + sealed::AtLeast<T> {}

macro_rules! impl_at_least {
    ($class:ident: $($target:ident),+) => {
        $(
            impl sealed::AtLeast<$target> for $class {}
            impl AtLeast<$target> for $class {}
        )+
    };
}

impl_at_least!(Pub: Pub, Prov, Opq, Att, Unatt);
impl_at_least!(Prov: Prov, Opq, Att, Unatt);
impl_at_least!(Opq: Opq, Att, Unatt);
impl_at_least!(Att: Att, Unatt);
impl_at_least!(Unatt: Unatt);

/// The class of a node that has a dependency of class `D`.
///
/// A dependency can only prevent a node from being computed, so the result is the weaker of `Self`
/// and `fail(D)`, where `fail` forgets reproducibility: `fail(opq) = prov`, and `fail(c) = c` for other classes.
pub trait WithDependency<D: Class>: Class + sealed::WithDependency<D> {
    /// The resulting class.
    type Output: Class;
}

/// `impl_with_dependency!(A, B => C)` means "a node of class A with a dependency of class B becomes a node of class C",
/// where A, B, and C are provability classes.
/// Or, in the formalism terms, `C = weaker(A, fail(B))`.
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
        C: AtLeast<T>,
    {
        Node::new(self.node)
    }

    /// Casts to [`Att`].
    pub fn into_attributable(self) -> Attributable<N>
    where
        C: AtLeast<Att>,
    {
        self.cast()
    }

    /// Casts to [`Unatt`].
    pub fn into_unattributable(self) -> Unattributable<N> {
        Node::new(self.node)
    }
}

/// A node type that can be used as a dependency (only scalars for now; `sent` will be added later).
pub trait DependencyNode<SP: SessionParameters>: sealed::DependencyNode<SP> {}

impl<SP: SessionParameters, T> sealed::DependencyNode<SP> for Scalar<SP, T> {
    fn dependency_ref(&self) -> ScalarRef<SP> {
        self.node.clone()
    }
}

impl<SP: SessionParameters, T> DependencyNode<SP> for Scalar<SP, T> {}

impl<C: Class, SP: SessionParameters, T> Node<C, Scalar<SP, T>> {
    /// Adds a dependency: the node will not be computed until `dependency` is available.
    ///
    /// The result has the weaker of the two classes.
    ///
    /// Fails if the node is already used by other nodes (as an argument or a dependency):
    /// dependencies must be added before that, to avoid having several different nodes with the same output slot.
    pub fn when<D, M>(self, dependency: &Node<D, M>) -> Result<Node<C::Output, Scalar<SP, T>>, RuntimeError>
    where
        D: Class,
        M: DependencyNode<SP>,
        C: WithDependency<D>,
    {
        self.node
            .with_dependency(sealed::DependencyNode::dependency_ref(&dependency.node))
            .map(Node::new)
    }
}
