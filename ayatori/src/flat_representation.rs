//! The flat representation of a protocol graph: a set of rules, each producing an action
//! (a computation, a message to send etc) when its conditions are satisfied.
//!
//! Built from the type-erased graph of [`graph_representation`](crate::graph_representation),
//! expanding the user-facing nodes into the internal ones described in `book/src/inner_workings.md`.

mod actions;
mod conditions;
mod rules;
mod ruleset;
#[cfg(all(test, feature = "dev"))]
mod tests;

pub(crate) use actions::{
    Action, CheckForwardedAction, CollectAction, ComputeDeserializeElementAction, ComputeMappingElementAction,
    ComputeScalarAction, ComputeSerializeAndSignElementAction, ComputeSerializeAndSignScalarAction,
    DeserializeForwardedAction, FirstOfAction, ForkOutputAction, MergeScalarsAction, SendBCAction, SendDMAction,
    TransposeForwardedAction,
};
pub(crate) use rules::{EvidenceSource, OnError};
pub(crate) use ruleset::{Ruleset, RulesetStateChange, find_node};
