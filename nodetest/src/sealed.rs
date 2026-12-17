//! Supertraits that prevent users from implementing the class and argument traits.
//!
//! The traits are `pub` (so that they can be used in public bounds), but live in a private module,
//! so they cannot be named, and therefore not implemented, outside of this crate.
//! They also carry the methods that expose crate-private types, so that those types
//! do not appear in the public API.

use alloc::vec::Vec;

use crate::{entities::SessionParameters, nodes::ScalarRef};

pub trait Class {}

pub trait AtLeast<T> {}

pub trait WithDependency<O> {}

pub trait ScalarArg<SP: SessionParameters> {
    fn node(&self) -> ScalarRef<SP>;
}

pub trait ScalarArgs<SP: SessionParameters> {
    fn nodes(self) -> Vec<ScalarRef<SP>>;
}

pub trait DependencyNode<SP: SessionParameters> {
    fn dependency_ref(&self) -> ScalarRef<SP>;
}
