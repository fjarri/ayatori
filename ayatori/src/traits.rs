use alloc::{boxed::Box, collections::BTreeSet};
use core::fmt::Debug;

use serde::{Deserialize, Serialize};
use signature::{DigestVerifier, Keypair, RandomizedDigestSigner, digest::FixedOutput, rand_core::TryCryptoRng};

use crate::{
    entities::{Erasable, RuntimeError},
    graph_representation::{BuildContext, ProtocolInputs, TComputeScalarArg},
};

#[cfg(doc)]
use crate::protocol_user_api::Session;

/// An ID of a protocol participant.
pub trait PartyId:
    'static + Debug + Clone + PartialEq + Eq + PartialOrd + Ord + Send + Sync + Serialize + for<'de> Deserialize<'de>
{
}

impl<T> PartyId for T where
    T: 'static
        + Debug
        + Clone
        + PartialEq
        + Eq
        + PartialOrd
        + Ord
        + Send
        + Sync
        + Serialize
        + for<'de> Deserialize<'de>
{
}

/// A (de)serializer that will be used for the protocol messages.
pub trait WireFormat: 'static {
    /// Serializes the given object into a bytestring.
    fn serialize<T: Serialize>(value: T) -> Result<Box<[u8]>, RuntimeError>;

    /// A possible deserialization error (format-specific).
    type DeError: serde::de::Error;

    /// Deserializes an object from the given bytestring.
    fn deserialize<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, Self::DeError>;
}

/// A set of types needed to execute a session.
///
/// These will be generally determined by the user, depending on what signature type
/// is used in the network in which they are running the protocol, and security requirements.
pub trait SessionParameters: 'static {
    /// The signer type.
    type Signer: Debug + RandomizedDigestSigner<Self::Digest, Self::Signature> + Keypair<VerifyingKey = Self::Verifier>;

    /// The hash type that will be used to pre-hash message payloads before signing.
    type Digest: FixedOutput + Default;

    /// The verifier type, which will also serve as a party identifier.
    type Verifier: PartyId + DigestVerifier<Self::Digest, Self::Signature> + Serialize + for<'de> Deserialize<'de>;

    /// The signature type corresponding to [`Signer`](`Self::Signer`) and [`Verifier`](`Self::Verifier`).
    type Signature: Send + Sync + Debug + Clone + Serialize + for<'de> Deserialize<'de>;

    /// The RNG used by the session computations.
    type Rng: TryCryptoRng;

    /// The type used to (de)serialize messages.
    type WireFormat: WireFormat;
}

/// Defines a protocol executable by a [`Session`].
pub trait Protocol<SP: SessionParameters>: 'static {
    /// Public data shared by all the participants.
    type SharedData: Clone + Erasable;

    /// Private party-specific data.
    type PrivateData: Clone + Erasable;

    /// The subset of shared data available when building the protocol.
    type BuildData: Debug + Sized;

    /// Protocol output.
    // The `Clone` bound is necessary to downcast the erased value to a typed one when the session is ready to finalize;
    // we cannot guarantee that there is only one reference to it at that point.
    type Output: Clone + Erasable;

    // TODO: its own trait?
    // TODO: since the output is fixed here, do we need a separate Output?
    type OutputNode: TComputeScalarArg<SP, Type = Self::Output>;

    /// Returns the set of all participants of the protocol.
    // TODO: can we merge it into build data somehow?
    // Also, is it necessary given that now we sign the hash of destinations?
    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier>;

    fn make_build_data(shared_data: &Self::SharedData) -> Self::BuildData;

    /// Builds the protocol graph, returning its output node.
    fn build(
        context: &BuildContext<SP, Self>,
        inputs: ProtocolInputs<SP, Self>,
    ) -> Result<Self::OutputNode, RuntimeError>;
}
