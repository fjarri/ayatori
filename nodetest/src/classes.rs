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
    entities::SessionParameters,
    functions::{AttributableArg, InfallibleArg, UnattributableArg},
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
// is the weaker of the two. With the current three classes, `fail(c) = c`, so the dependency must simply
// be castable to the node's class; to depend on something weaker, cast the node first.

impl<SP: SessionParameters, T> Infallible<Scalar<SP, T>> {
    /// Adds a dependency: the node will not be computed until `dependency` is available.
    #[must_use]
    pub fn when(self, dependency: &impl InfallibleArg<SP>) -> Self {
        Self(self.0.with_dependency(dependency.node()))
    }
}

impl<SP: SessionParameters, T> Attributable<Scalar<SP, T>> {
    /// Adds a dependency: the node will not be computed until `dependency` is available.
    #[must_use]
    pub fn when(self, dependency: &impl AttributableArg<SP>) -> Self {
        Self(self.0.with_dependency(dependency.node()))
    }
}

impl<SP: SessionParameters, T> Unattributable<Scalar<SP, T>> {
    /// Adds a dependency: the node will not be computed until `dependency` is available.
    #[must_use]
    pub fn when(self, dependency: &impl UnattributableArg<SP>) -> Self {
        Self(self.0.with_dependency(dependency.node()))
    }
}
