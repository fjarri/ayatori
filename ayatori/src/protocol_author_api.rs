//! The API to be used by the code that implements the protocol, or tests for it.
//!
//! Protocol graphs are built from nodes with the failure class of every node tracked at compile time
//! (see the "User-facing representation" chapter of the book).

pub use crate::{
    entities::{
        Erasable, EvidenceVerdict, FullName, MaybeAttributableError, PartyGroup, RuntimeError, SenderError, SessionId,
        SpuriousError, ThirdPartyError, ThresholdGroup,
    },
    traits::{
        AttributableProtocol, BuildContext, PartyId, Protocol, ProvableProtocol, SecretInputs, SessionParameters,
        UnattributableProtocol, WireFormat,
    },
    typed_graph::*,
};
