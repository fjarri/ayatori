#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]

extern crate alloc;

#[expect(
    dead_code,
    unused_imports,
    reason = "the parts used only by `execution` and the old graph are unused while `execution` is disabled"
)]
mod entities;
// Disabled while the internals are switched to the new graph API (Phase C1).
#[cfg(any())]
mod execution;
#[expect(
    dead_code,
    unused_imports,
    reason = "only used by `execution`, which is temporarily disabled"
)]
mod flat_representation;
#[expect(
    dead_code,
    unused_imports,
    reason = "the parts used only by `execution` are unused while it is disabled; will be removed in Phase C2"
)]
mod graph_representation;
mod traced_error;
mod traits;
#[expect(
    dead_code,
    reason = "some parts are only used by `execution`, which is temporarily disabled"
)]
mod typed_graph;

pub mod protocol_author_api;
pub mod protocol_user_api;

#[cfg(feature = "dev")]
pub mod dev;

pub use signature;
