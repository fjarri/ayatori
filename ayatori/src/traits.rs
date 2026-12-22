use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::String,
};
use core::fmt::Debug;

use serde::{Deserialize, Serialize};
use signature::{
    DigestVerifier, Keypair, RandomizedDigestSigner,
    digest::FixedOutput,
    rand_core::{SeedableRng, TryCryptoRng},
};

use crate::{
    entities::{Erasable, RuntimeError, Value},
    graph_representation::{Att, Class, Node, Prov, Scalar, Unatt},
};

#[cfg(doc)]
use crate::{
    execution::Session,
    graph_representation::{secret_input, with_prefix},
};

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
    ///
    /// A separate RNG is derived for every function call that uses randomness
    /// (from a master seed and the identity of the call), so it must be seedable.
    type Rng: TryCryptoRng + SeedableRng;

    /// The type used to (de)serialize messages.
    type WireFormat: WireFormat;
}

/// The context a protocol graph is built in.
#[derive_where::derive_where(Debug)]
pub struct BuildContext<SP: SessionParameters> {
    my_id: SP::Verifier,
}

impl<SP: SessionParameters> BuildContext<SP> {
    pub(crate) fn new(my_id: &SP::Verifier) -> Self {
        Self { my_id: my_id.clone() }
    }

    /// The ID of the party the graph is built for.
    ///
    /// Note that when evidence is verified, the graph is built for the party that reported the failure.
    pub fn my_id(&self) -> &SP::Verifier {
        &self.my_id
    }
}

/// The values of the secret inputs of the protocol (the [`secret_input`] nodes), by name.
#[derive(Debug, Default)]
pub struct SecretInputs(BTreeMap<String, Value>);

impl SecretInputs {
    /// Creates an empty set of inputs.
    #[must_use]
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Adds the value of the input `name`.
    ///
    /// For a [`secret_input`] created inside [`with_prefix`], the name includes the prefixes (`prefix/name`).
    #[must_use]
    pub fn input<T: Erasable>(self, name: &str, value: T) -> Self {
        let mut inputs = self.0;
        inputs.insert(name.into(), Value::new(value));
        Self(inputs)
    }

    pub(crate) fn into_inner(self) -> BTreeMap<String, Value> {
        self.0
    }
}

/// Defines a protocol that can be executed by a [`Session`].
///
/// The failure class of the protocol is the class of its output node, [`Self::Class`];
/// [`ProvableProtocol`], [`AttributableProtocol`] and [`UnattributableProtocol`] are shorthands for the common cases.
pub trait Protocol<SP: SessionParameters>: 'static {
    /// The class of the output node.
    type Class: Class;

    /// Public data shared by all the participants.
    ///
    /// The graph is built from it alone (along with the party's ID), so that evidence of a failure
    /// can be verified by anyone knowing this data.
    type SharedData;

    /// Private party-specific data.
    type PrivateData;

    /// Protocol output.
    // The `Clone` bound is necessary to downcast the erased value to a typed one when the session is ready to finalize;
    // we cannot guarantee that there is only one reference to it at that point.
    type Output: Clone + Erasable;

    /// Returns the set of all participants of the protocol.
    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier>;

    /// Decomposes the private data object into the values of the [`secret_input`] nodes.
    fn make_secret_inputs(private_data: &Self::PrivateData) -> SecretInputs;

    /// Builds the protocol graph, returning its output node.
    #[expect(
        clippy::type_complexity,
        reason = "spelled out so that the class and the output type are visible"
    )]
    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Self::Class, Scalar<SP, Self::Output>>, RuntimeError>;
}

/// A protocol whose failures can all be attributed to specific parties, with evidence.
pub trait ProvableProtocol<SP: SessionParameters>: Protocol<SP, Class = Prov> {}

impl<SP: SessionParameters, P: Protocol<SP, Class = Prov>> ProvableProtocol<SP> for P {}

/// A protocol whose failures can all be attributed to specific parties, but not always with evidence.
pub trait AttributableProtocol<SP: SessionParameters>: Protocol<SP, Class = Att> {}

impl<SP: SessionParameters, P: Protocol<SP, Class = Att>> AttributableProtocol<SP> for P {}

/// A protocol some of whose failures cannot be attributed to anyone.
pub trait UnattributableProtocol<SP: SessionParameters>: Protocol<SP, Class = Unatt> {}

impl<SP: SessionParameters, P: Protocol<SP, Class = Unatt>> UnattributableProtocol<SP> for P {}
