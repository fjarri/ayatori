//! Supertraits that prevent users from implementing the class and argument traits.
//!
//! The traits are `pub` (so that they can be used in public bounds), but live in a private module,
//! so they cannot be named, and therefore not implemented, outside of this crate.
//! They also carry the methods that expose crate-private types, so that those types
//! do not appear in the public API.
//!
//! The sealed supertraits of the argument extraction traits live in `erased::sealed` instead,
//! so that `erased` does not depend on anything but `entities`.

use alloc::vec::Vec;

use super::{
    entities::{RuntimeError, SessionParameters},
    graph::NodeRef,
    prefix::Rebuilder,
};

pub trait Class {}

pub trait WeakensTo<T> {}

pub trait WithDependency<O> {}

pub trait Fail {}

pub trait Collected {}

pub trait Weakest<O> {}

pub trait FnKind {}

pub trait FnArg<SP: SessionParameters> {
    fn node(&self) -> NodeRef<SP>;
}

pub trait FnArgs<SP: SessionParameters> {
    fn nodes(self) -> Vec<NodeRef<SP>>;
}

pub trait DependencyNode<SP: SessionParameters> {
    fn dependency_ref(&self) -> NodeRef<SP>;
}

pub trait Dependent<SP: SessionParameters>: Sized {
    fn with_dependency(self, dependency: NodeRef<SP>) -> Result<Self, RuntimeError>;
}

pub trait Prefixable<SP: SessionParameters>: Sized {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError>;
}
