use alloc::{collections::BTreeSet, vec::Vec};

use super::rules::OnError;
use crate::{
    entities::{
        AnyTag, ComputedMappingTag, ComputedScalarTag, FirstOfTag, FullName, LocalSignedBCTag, LocalSignedDMTag,
        MappingTag, MergedScalarTag, ReceivedForwardTag, ReceivedTag, RemoteSignedTag, ScalarTag, SentBCTag, SentDMTag,
        SerdeAdapter, TransposedForwardTag, VerifiedForwardTag,
    },
    graph_representation::{MakeCollected, MakeMerged, MappingFunction, ScalarFunction, Side},
    traits::SessionParameters,
};

/// Calls a scalar function (`sf`, or the function of a fork) with the given positional arguments.
#[derive_where::derive_where(Debug)]
pub(crate) struct ComputeScalarAction<SP: SessionParameters> {
    pub(crate) store_in: ComputedScalarTag,
    pub(crate) function: ScalarFunction<SP>,
    pub(crate) args: Vec<ScalarTag>,
}

/// Takes the value of one side of a computed fork; stores nothing if the fork returned the other side.
#[derive(Debug)]
pub(crate) struct ForkOutputAction {
    pub(crate) store_in: ComputedScalarTag,
    pub(crate) fork: ComputedScalarTag,
    pub(crate) side: Side,
}

/// Calls a mapping function for the entry `index`, with the given positional arguments
/// (for mapping arguments, their entries for `index` are passed).
#[derive_where::derive_where(Debug)]
pub(crate) struct ComputeMappingElementAction<SP: SessionParameters> {
    pub(crate) store_in: ComputedMappingTag,
    pub(crate) index: SP::Verifier,
    pub(crate) function: MappingFunction<SP>,
    pub(crate) args: Vec<AnyTag>,
    pub(crate) on_error: OnError,
}

/// Serializes and signs a scalar value to be broadcasted.
#[derive_where::derive_where(Debug)]
pub(crate) struct ComputeSerializeAndSignScalarAction<SP: SessionParameters> {
    pub(crate) store_in: LocalSignedBCTag,
    pub(crate) data: ScalarTag,
    pub(crate) message_name: FullName,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
}

/// Serializes and signs the entry `index` of a mapping, to be sent to `index` as a direct message.
#[derive_where::derive_where(Debug)]
pub(crate) struct ComputeSerializeAndSignElementAction<SP: SessionParameters> {
    pub(crate) store_in: LocalSignedDMTag,
    pub(crate) index: SP::Verifier,
    pub(crate) data: MappingTag,
    pub(crate) message_name: FullName,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
}

/// Checks and deserializes a signed value received from `index`.
#[derive_where::derive_where(Debug)]
pub(crate) struct ComputeDeserializeElementAction<SP: SessionParameters> {
    pub(crate) store_in: ReceivedTag,
    pub(crate) index: SP::Verifier,
    pub(crate) data: RemoteSignedTag,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
    pub(crate) expected_senders: BTreeSet<SP::Verifier>,
    /// Whether a destination is expected in the metadata (a direct message), or not (a broadcast).
    pub(crate) is_direct: bool,
    pub(crate) on_error: OnError,
}

#[derive_where::derive_where(Debug)]
pub(crate) struct SendBCAction<SP: SessionParameters> {
    pub(crate) store_in: SentBCTag,
    pub(crate) to_send: LocalSignedBCTag,
    pub(crate) destinations: BTreeSet<SP::Verifier>,
}

#[derive_where::derive_where(Debug)]
pub(crate) struct SendDMAction<SP: SessionParameters> {
    pub(crate) store_in: SentDMTag,
    pub(crate) to_send: LocalSignedDMTag,
    pub(crate) destination: SP::Verifier,
}

/// Checks the authenticity of the values forwarded by `index` (`check-forwarded`).
#[derive_where::derive_where(Debug)]
pub(crate) struct CheckForwardedAction<SP: SessionParameters> {
    pub(crate) store_in: VerifiedForwardTag,
    pub(crate) index: SP::Verifier,
    pub(crate) data: ReceivedTag,
    pub(crate) original_label: FullName,
    pub(crate) senders: BTreeSet<SP::Verifier>,
    pub(crate) on_error: OnError,
}

/// Extracts the values sent by `index` from a collection of verified forwarded messages (`transpose-forwarded`).
#[derive_where::derive_where(Debug)]
pub(crate) struct TransposeForwardedAction<SP: SessionParameters> {
    pub(crate) store_in: TransposedForwardTag,
    pub(crate) index: SP::Verifier,
    pub(crate) data: ScalarTag,
}

/// Deserializes the forwarded values sent by `index` (`deserialize-and-check-forwarded`).
#[derive_where::derive_where(Debug)]
pub(crate) struct DeserializeForwardedAction<SP: SessionParameters> {
    pub(crate) store_in: ReceivedForwardTag,
    pub(crate) index: SP::Verifier,
    pub(crate) data: TransposedForwardTag,
    pub(crate) serde_adapter: SerdeAdapter<SP::WireFormat>,
    pub(crate) make: MakeCollected<SP>,
    pub(crate) on_error: OnError,
}

/// Marks that one of the two dependencies of `first-of` is available.
#[derive(Debug)]
pub(crate) struct FirstOfAction {
    pub(crate) store_in: FirstOfTag,
}

/// Collects the ready entries of a mapping with the given IDs into a scalar
/// (also used for `send_all`, where the mapping is the `sent-dm` one).
#[derive_where::derive_where(Debug)]
pub(crate) struct CollectAction<SP: SessionParameters> {
    pub(crate) store_in: ScalarTag,
    /// The mapping whose entries are collected (may differ from the one the quorum is checked on).
    pub(crate) values: MappingTag,
    pub(crate) sources: BTreeSet<SP::Verifier>,
    pub(crate) make: MakeCollected<SP>,
}

/// Takes the value of whichever of the two (mutually exclusive) scalars is ready.
#[derive(Debug)]
pub(crate) struct MergeScalarsAction {
    pub(crate) store_in: MergedScalarTag,
    pub(crate) left: ScalarTag,
    pub(crate) right: ScalarTag,
    pub(crate) make: MakeMerged,
}

#[derive_where::derive_where(Debug)]
pub(crate) enum Action<SP: SessionParameters> {
    ComputeScalar(ComputeScalarAction<SP>),
    ForkOutput(ForkOutputAction),
    ComputeMappingElement(ComputeMappingElementAction<SP>),
    ComputeSerializeAndSignScalar(ComputeSerializeAndSignScalarAction<SP>),
    ComputeSerializeAndSignElement(ComputeSerializeAndSignElementAction<SP>),
    ComputeDeserializeElement(ComputeDeserializeElementAction<SP>),
    SendBC(SendBCAction<SP>),
    SendDM(SendDMAction<SP>),
    Collect(CollectAction<SP>),
    MergeScalar(MergeScalarsAction),
    CheckForwarded(CheckForwardedAction<SP>),
    TransposeForwarded(TransposeForwardedAction<SP>),
    DeserializeForwarded(DeserializeForwardedAction<SP>),
    FirstOf(FirstOfAction),
}
