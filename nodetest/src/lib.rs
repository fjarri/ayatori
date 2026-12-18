#![no_std]
#![allow(missing_docs)]
// Most of the node contents are only read by the (not yet written) graph processing logic.
#![allow(dead_code)]

//! A prototype of the user-facing graph node types described in `book/src/formalism.md`.
//!
//! Scalar, mapping, forwardable and `sent` nodes, with the failure class of every node tracked at compile time.
//! Only the types, constructors and conversions are here; the actual logic is stubbed.

extern crate alloc;

mod classes;
#[doc(hidden)]
pub mod compile_checks;
mod constructors;
mod entities;
mod functions;
mod messages;
mod nodes;
mod sealed;
#[cfg(test)]
mod tests;

pub use classes::{
    Att, Attributable, Class, Collected, DependencyNode, Dependent, Fail, Node, Opaque, Opq, Prov, Provable, Pub,
    Public, Unatt, Unattributable, WeakensTo, Weakest, WithDependency,
};
pub use constructors::{
    Collection, Forked, Merged, collect, collect_into, compute_fork_attributable, compute_fork_opaque,
    compute_fork_provable, compute_fork_public, compute_fork_unattributable, compute_mapping_attributable,
    compute_mapping_opaque, compute_mapping_provable, compute_mapping_public, compute_mapping_unattributable,
    compute_scalar_attributable, compute_scalar_opaque, compute_scalar_provable, compute_scalar_public,
    compute_scalar_unattributable, merge, merge_sent, public_input, secret_input, secret_rng,
};
pub use entities::{Either, NonAdversarialError, SessionParameters, UnattributableFailure};
pub use functions::{ByRef, ExtractArg, ExtractArgs, FnArg, FnArgs, FnKind, FreshRng, MappingFn, ScalarFn};
pub use messages::{
    BroadcastMessageIn, BroadcastMessageOut, DirectMessageIn, DirectMessageOut, ForwardedMessageIn,
    ForwardedMessageOut, MessageValue, broadcast_message, direct_message, forwarded_message,
};
pub use nodes::{Forwardable, Mapping, Rng, Scalar, Sent};
