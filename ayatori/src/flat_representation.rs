//! The flat representation of a protocol graph: a set of rules, each producing an action
//! (a computation, a message to send etc) when its conditions are satisfied.
//!
//! Built from the type-erased graph of [`typed_graph`](crate::typed_graph),
//! expanding the user-facing nodes into the internal ones described in `book/src/inner_workings.md`.

mod actions;
mod conditions;
mod rules;
mod ruleset;
#[cfg(all(test, feature = "dev"))]
mod tests;

pub(crate) use actions::{
    Action, CollectAction, ComputeDeserializeElementAction, ComputeMappingElementAction, ComputeScalarAction,
    ComputeSerializeAndSignElementAction, ComputeSerializeAndSignScalarAction, ForkOutputAction, MergeScalarsAction,
    SendBCAction, SendDMAction,
};
pub(crate) use rules::OnError;
pub(crate) use ruleset::{Ruleset, RulesetStateChange, find_node};
