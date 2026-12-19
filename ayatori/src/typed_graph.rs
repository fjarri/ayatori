//! The user-facing graph node types described in `book/src/formalism.md`.
//!
//! Scalar, mapping, forwardable and `sent` nodes, with the failure class of every node tracked at compile time.
//! Only the types, constructors, conversions and traversals are here; the graph is turned into rules
//! by [`flat_representation`](crate::flat_representation).
//!
//! Exported as [`protocol_author_api::typed_graph`](crate::protocol_author_api::typed_graph).

mod args;
mod classes;
mod compile_checks;
mod constructors;
mod entities;
mod erased;
mod graph;
mod messages;
mod nodes;
mod sealed;
#[cfg(all(test, feature = "dev"))]
mod tests;
mod traversal;

pub use args::{FnArg, FnArgs, MappingFn, ScalarFn};
pub use classes::{Att, Class, Collected, Fail, Opq, Prov, Pub, Unatt, WeakensTo, Weakest, WithDependency};
pub use constructors::{
    Collection, Merged, collect, collect_into, compute_fork_attributable, compute_fork_opaque, compute_fork_provable,
    compute_fork_public, compute_fork_unattributable, compute_mapping_attributable, compute_mapping_opaque,
    compute_mapping_provable, compute_mapping_public, compute_mapping_unattributable, compute_scalar_attributable,
    compute_scalar_opaque, compute_scalar_provable, compute_scalar_public, compute_scalar_unattributable, merge,
    merge_sent, public_input, secret_input, secret_rng,
};
pub use entities::{Either, NonAdversarialError, UnattributableFailure};
pub use erased::ExtractArgs;
pub use messages::{
    BroadcastMessageIn, BroadcastMessageOut, DirectMessageIn, DirectMessageOut, ForwardedMessageIn,
    ForwardedMessageOut, MessageValue, broadcast_message, direct_message, forwarded_message,
};
// Used by the graph processing.
pub(crate) use erased::{MappingFunction, ScalarFunction};
pub(crate) use graph::{NodeKind, NodeRef, Shape, Side};
pub(crate) use traversal::{Edges, check_satisfiable, leaves_first, roots_first};

pub use nodes::{DependencyNode, Dependent, Fork, ForkOutputs, Forwardable, Mapping, Node, Rng, Scalar, Sent};
