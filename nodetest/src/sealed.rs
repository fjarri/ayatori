//! Supertraits that prevent users from implementing the class and argument traits.
//!
//! The traits are `pub` (so that they can be used in public bounds), but live in a private module,
//! so they cannot be named, and therefore not implemented, outside of this crate.

pub trait Class {}

pub trait AtLeast<T> {}

pub trait Weaker<O> {}

pub trait ScalarArg {}

pub trait ScalarArgs {}

pub trait DependencyNode {}
