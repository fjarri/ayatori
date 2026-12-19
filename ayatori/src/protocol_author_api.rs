//! The API to be used by the code that implements the protocol, or tests for it.

pub use crate::{
    entities::{
        Args, AssociatedData, Erasable, EvidenceVerdict, FullName, MaybeAttributableError, OneOrBoth, PartyGroup,
        RuntimeError, SenderError, SenderErrorWithReveal, SerdeAdapter, SerializeArgs, SerializedValue, SessionId,
        SignedHash, SignedValue, SpuriousError, ThirdPartyError, ThresholdGroup, UnattributableError, UnionCastError,
        ValueMetadata, VerificationError, VerifiedValue,
    },
    graph_representation::{
        AnyNode, ArgNodes, BroadcastArg, BroadcastMessageIn, BroadcastMessageOut, Collect, CollectArg, ComputeMapping,
        ComputeMappingArg, ComputeMappingArgs, ComputeScalar, ComputeScalarArg, ComputeScalarArgs, Dependency,
        DeserializeAndCheck, DirectMessageArg, DirectMessageIn, DirectMessageOut, MergeScalars, Node, PartyBuildData,
        PrivateInputs, ProtocolArgs, ProtocolSignature, PublicInputs, Receive, ScalarArgument, SendAll, SendBC, SendDM,
        SerializeAndSignBC, SerializeAndSignDM, broadcast_message, call_protocol, collect, collect_into,
        compute_forked_scalar, compute_forked_scalar_with_rng, compute_mapping, compute_mapping_sender_fallible,
        compute_mapping_sender_fallible_with_reveal, compute_mapping_third_party_fallible, compute_mapping_with_rng,
        compute_scalar, compute_scalar_third_party_attributable, compute_scalar_with_rng, constant, direct_message,
        mapping_alias, merge_scalars, scalar_alias, send_all,
    },
    traits::{ComposableProtocol, ExecutableProtocol, PartyId, SessionParameters, WireFormat},
};

/// The new graph API, with the failure class of every node tracked at compile time
/// (see the "User-facing representation" chapter of the book).
///
/// Will replace the graph nodes above.
pub mod typed_graph {
    pub use crate::typed_graph::*;
}
