//! Failure classes of nodes.
//!
//! Every node the user gets is wrapped in one of the class newtypes.
//! The wrapped node cannot be extracted, and the newtypes can only be created by the constructors
//! in this crate, so the class of a node cannot be forged.
//!
//! The classes are ordered `Infallible > Attributable > Unattributable`;
//! a node can be cast to any weaker class (`From`/`into_*`), but never to a stronger one.
//! (`Provable` will go between `Infallible` and `Attributable`.)

use crate::{
    entities::{Erasable, SessionParameters},
    functions::UnattributableArg,
    nodes::Scalar,
};

/// A node whose subgraph cannot fail (except for runtime and spurious errors).
#[derive(Debug)]
pub struct Infallible<N>(pub(crate) N);

/// A node whose subgraph can only fail in a way attributable to a specific party.
#[derive(Debug)]
pub struct Attributable<N>(pub(crate) N);

/// A node whose subgraph can fail in a way that cannot be attributed to a specific party.
#[derive(Debug)]
pub struct Unattributable<N>(pub(crate) N);

impl<N> From<Infallible<N>> for Attributable<N> {
    fn from(source: Infallible<N>) -> Self {
        Self(source.0)
    }
}

impl<N> From<Infallible<N>> for Unattributable<N> {
    fn from(source: Infallible<N>) -> Self {
        Self(source.0)
    }
}

impl<N> From<Attributable<N>> for Unattributable<N> {
    fn from(source: Attributable<N>) -> Self {
        Self(source.0)
    }
}

impl<N> Infallible<N> {
    /// Casts to a weaker class.
    pub fn into_attributable(self) -> Attributable<N> {
        self.into()
    }

    /// Casts to a weaker class.
    pub fn into_unattributable(self) -> Unattributable<N> {
        self.into()
    }
}

impl<N> Attributable<N> {
    /// Casts to a weaker class.
    pub fn into_unattributable(self) -> Unattributable<N> {
        self.into()
    }
}

// A dependency can only prevent a node from being computed, so the class of a node with a dependency
// is the weaker of the node's class and `fail(dependency's class)`.
// With the current three classes `fail(c) = c`; once `Provable`/`p'` are added, the table below
// will encode `fail(p') = p` as well.

/// Adding a dependency to a node.
///
/// Implemented for every pair of classes; the result has the weaker of the two classes.
pub trait When<D> {
    /// The node with the dependency added.
    type Output;

    /// Adds a dependency: the node will not be computed until `dependency` is available.
    #[must_use]
    fn when(self, dependency: &D) -> Self::Output;
}

macro_rules! impl_when {
    ($node:ident, $dep:ident => $output:ident) => {
        impl<SP: SessionParameters, T, U: Erasable> When<$dep<Scalar<SP, U>>> for $node<Scalar<SP, T>> {
            type Output = $output<Scalar<SP, T>>;

            fn when(self, dependency: &$dep<Scalar<SP, U>>) -> Self::Output {
                $output(self.0.with_dependency(UnattributableArg::node(dependency)))
            }
        }
    };
}

impl_when!(Infallible, Infallible => Infallible);
impl_when!(Infallible, Attributable => Attributable);
impl_when!(Infallible, Unattributable => Unattributable);
impl_when!(Attributable, Infallible => Attributable);
impl_when!(Attributable, Attributable => Attributable);
impl_when!(Attributable, Unattributable => Unattributable);
impl_when!(Unattributable, Infallible => Unattributable);
impl_when!(Unattributable, Attributable => Unattributable);
impl_when!(Unattributable, Unattributable => Unattributable);
