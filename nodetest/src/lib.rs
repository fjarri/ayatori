#![no_std]
#![allow(missing_docs)]
// Most of the node contents are only read by the (not yet written) graph processing logic.
#![allow(dead_code)]

//! A prototype of the user-facing graph node types described in `book/src/formalism.md`.
//!
//! For now only scalar nodes, scalar computations and public inputs,
//! with the failure class of every node tracked at compile time.
//! Only the types, constructors and conversions are here; the actual logic is stubbed.

extern crate alloc;

mod classes;
#[doc(hidden)]
pub mod compile_checks;
mod constructors;
mod entities;
mod functions;
mod nodes;
mod sealed;
#[cfg(test)]
mod tests;

pub use classes::{
    AtLeast, Att, Attributable, Class, DependencyNode, Node, Opaque, Opq, Prov, Provable, Pub, Public, Unatt,
    Unattributable, WithDependency,
};
pub use constructors::{
    compute_scalar_attributable, compute_scalar_opaque, compute_scalar_provable, compute_scalar_public,
    compute_scalar_unattributable, public_input, secret_rng,
};
pub use entities::{NonAdversarialError, SessionParameters, UnattributableFailure};
pub use functions::{ByRef, ExtractArg, ExtractArgs, FreshRng, ScalarArg, ScalarArgs};
pub use nodes::{Rng, Scalar};
