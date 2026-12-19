#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]

extern crate alloc;

mod entities;
mod execution;
mod flat_representation;
mod graph_representation;
mod traced_error;
mod traits;
#[expect(
    dead_code,
    reason = "the node contents are only read by the graph processing, which does not use this module yet"
)]
mod typed_graph;

pub mod protocol_author_api;
pub mod protocol_user_api;

#[cfg(feature = "dev")]
pub mod dev;

pub use signature;
