use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};
use core::marker::PhantomData;

use serde::{Deserialize, Serialize};

use super::{
    specific_nodes::{
        Collect, ComputeMapping, ComputeMappingKind, ComputeScalar, ComputeScalarKind, Constant, DeserializeAndCheck,
        GeneralizedNode, MergeScalars, Node, NodeId, Receive, SendAll, SendBC, SendDM, SerializeAndSignBC,
        SerializeAndSignDM, SessionRng,
    },
    typed_args::{
        TBroadcastArg, TCollectArg, TComputeMappingArg, TComputeMappingArgs, TComputeScalarArg, TComputeScalarArgs,
        TDirectMessageArg,
    },
    typed_function_args::{CallContext, ExtractArgs, Refs, ScalarFnArgs},
    typed_nodes::{
        SubprotocolArg, SubprotocolOutput, TCollect, TComputeMapping, TComputeScalar, TConstant, TDeserializeAndCheck,
        TMergeScalars, TReceive,
    },
    union_nodes::CollectArg,
};
use crate::{
    entities::{
        Args, AssociatedData, ComputedMappingTag, ComputedScalarTag, ConstantTag, DeserializeArgs, DeserializeFunction,
        Erasable, EvidenceVerdict, FullName, LocalSignedBCTag, LocalSignedDMTag, MaybeAttributableError,
        MergedScalarTag, OneOrBoth, PartyGroup, RemoteSignedTag, RuntimeError, SenderAttributableMappingFunction,
        SenderAttributableVerificationFunction, SenderAttributableWithRevealMappingFunction, SenderError,
        SenderErrorWithReveal, SerdeAdapter, SerializeAndSignBCFunction, SerializeAndSignDMFunction, SerializeArgs,
        SessionId, SignedValue, SimpleMappingFunction, SimpleScalarFunction, TUnattributableScalarFunction,
        ThirdPartyAttributableMappingFunction, ThirdPartyAttributableScalarFunction,
        ThirdPartyAttributableVerificationFunction, ThirdPartyError, UnattributableError,
        UnattributableMappingFunction, UnattributableMappingFunctionWithRng, UnattributableOptionalScalarFunction,
        UnattributableScalarFunction, UnattributableScalarFunctionWithRng, Value,
    },
    traced_error::TraceableResult,
    traits::SessionParameters,
};

#[cfg(doc)]
use crate::protocol_author_api::Protocol;

pub(crate) fn private_data_leaf<SP: SessionParameters, T: Erasable>() -> TConstant<SP, T> {
    TConstant::new(Node::new(Constant {
        store_in: ConstantTag::new("private-data"),
        phantom: PhantomData,
    }))
}

pub(crate) fn shared_data_leaf<SP: SessionParameters, T: Erasable>() -> TConstant<SP, T> {
    TConstant::new(Node::new(Constant {
        store_in: ConstantTag::new("shared-data"),
        phantom: PhantomData,
    }))
}

pub(crate) fn session_rng_leaf<SP: SessionParameters>() -> Node<SessionRng<SP>> {
    Node::new(SessionRng::new())
}

/// Creates a scalar node that returns `value` every time it is called.
pub fn constant<SP: SessionParameters, Ret: Erasable>(name: &str, value: Ret) -> TComputeScalar<SP, Ret> {
    let erased_value = Value::new(value);
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::Unattributable(UnattributableScalarFunction::new_with_name(
                name,
                move |_args| Ok(erased_value.clone()),
            )),
        },
        args: Vec::new(),
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Creates a scalar node that repackages another scalar node.
///
/// Used to attach dependencies to an externally passed node.
// TODO: review this when fixing the bug with creting duplicate slots when adding dependencies
// Why do we even need to attach dependencies to an externally passed node?
#[must_use]
pub fn scalar_alias<SP: SessionParameters, T: Erasable>(
    name: &str,
    node: &impl TComputeScalarArg<SP, Type = T>,
) -> TComputeScalar<SP, T> {
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::Unattributable(UnattributableScalarFunction::new_with_name(
                "alias",
                move |args| Ok(args.get_value(0)?.clone()),
            )),
        },
        args: vec![node.erase()],
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Creates a mapping node that repackages another mapping node.
///
/// Used to attach dependencies to an externally passed node.
#[must_use]
pub fn mapping_alias<SP: SessionParameters, T: Erasable>(
    name: &str,
    node: &impl TComputeMappingArg<SP, Type = T>,
) -> TComputeMapping<SP, T> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::Simple {
            function: SimpleMappingFunction::Unattributable(UnattributableMappingFunction::new_with_name(
                "alias",
                move |_id, args| Ok(args.get_value(0)?.clone()),
            )),
        },
        args: vec![node.erase()],
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Calls `function` and saves the result to the scalar slot `name`.
pub fn compute_scalar<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&Args<SP>) -> Result<Ret, UnattributableError>,
    args: impl TComputeScalarArgs<SP>,
) -> TComputeScalar<SP, Ret> {
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::Unattributable(UnattributableScalarFunction::new_erased(function)),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Calls `function` and saves the result to the scalar slot `name`.
pub fn compute_scalar_typed<SP, A, R, F>(name: &str, args: A, function: F) -> TComputeScalar<SP, R>
where
    SP: SessionParameters,
    A: ScalarFnArgs<SP>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, UnattributableError>,
{
    let function = SimpleScalarFunction::TUnattributable(TUnattributableScalarFunction::new(
        move |values: &[Value], context: &CallContext<SP>| {
            function(<A::Types as ExtractArgs<SP>>::extract(values, context)?).map(Value::new)
        },
    ));

    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::Simple { function },
        args: args.nodes(),
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Same as [`compute_scalar`], but `function` may use an RNG.
pub fn compute_scalar_with_rng<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&mut SP::Rng, &Args<SP>) -> Result<Ret, UnattributableError>,
    args: impl TComputeScalarArgs<SP>,
) -> TComputeScalar<SP, Ret> {
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::UnattributableWithRng(UnattributableScalarFunctionWithRng::new_erased(
                function,
            )),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

fn fork_left<SP: SessionParameters, LRet: Erasable + Clone, RRet: Erasable + Clone>(
    lname: &str,
    fork: &TComputeScalar<SP, OneOrBoth<LRet, RRet>>,
) -> TComputeScalar<SP, LRet> {
    let args = TComputeScalarArgs::erase((fork,));
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(lname),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::UnattributableOptional(UnattributableOptionalScalarFunction::new(|args| {
                match args.get::<OneOrBoth<LRet, RRet>>(0)? {
                    OneOrBoth::Left(left) | OneOrBoth::Both { left, .. } => Ok(Some(Value::new(left.clone()))),
                    OneOrBoth::Right(_) => Ok(None),
                }
            })),
        },
        args,
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

fn fork_right<SP: SessionParameters, LRet: Erasable + Clone, RRet: Erasable + Clone>(
    rname: &str,
    fork: &TComputeScalar<SP, OneOrBoth<LRet, RRet>>,
) -> TComputeScalar<SP, RRet> {
    let args = TComputeScalarArgs::erase((fork,));
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(rname),
        kind: ComputeScalarKind::Simple {
            function: SimpleScalarFunction::UnattributableOptional(UnattributableOptionalScalarFunction::new(|args| {
                match args.get::<OneOrBoth<LRet, RRet>>(0)? {
                    OneOrBoth::Right(right) | OneOrBoth::Both { right, .. } => Ok(Some(Value::new(right.clone()))),
                    OneOrBoth::Left(_) => Ok(None),
                }
            })),
        },
        args,
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Calls `function` and splits the result into two nodes, depending on the variant used in the return value.
///
/// Both `lname` and `rname` results may or may not be created (and therefore won't trigger any dependent nodes),
/// depending on what `function` returns.
pub fn compute_forked_scalar<SP: SessionParameters, LRet: Erasable + Clone, RRet: Erasable + Clone>(
    fork_name: &str,
    lname: &str,
    rname: &str,
    function: impl 'static + Send + Sync + Fn(&Args<SP>) -> Result<OneOrBoth<LRet, RRet>, UnattributableError>,
    args: impl TComputeScalarArgs<SP>,
) -> (TComputeScalar<SP, LRet>, TComputeScalar<SP, RRet>) {
    let fork = compute_scalar(fork_name, function, args);
    let lnode = fork_left::<SP, LRet, RRet>(lname, &fork);
    let rnode = fork_right::<SP, LRet, RRet>(rname, &fork);
    (lnode, rnode)
}

/// Same as [`compute_forked_scalar`], but `function` may use an RNG.
pub fn compute_forked_scalar_with_rng<SP: SessionParameters, LRet: Erasable + Clone, RRet: Erasable + Clone>(
    fork_name: &str,
    lname: &str,
    rname: &str,
    function: impl 'static + Send + Sync + Fn(&mut SP::Rng, &Args<SP>) -> Result<OneOrBoth<LRet, RRet>, UnattributableError>,
    args: impl TComputeScalarArgs<SP>,
) -> (TComputeScalar<SP, LRet>, TComputeScalar<SP, RRet>) {
    let fork = compute_scalar_with_rng(fork_name, function, args);
    let lnode = fork_left::<SP, LRet, RRet>(lname, &fork);
    let rnode = fork_right::<SP, LRet, RRet>(rname, &fork);
    (lnode, rnode)
}

/// Calls `function` and saves the result to the scalar slot `name`.
pub fn compute_scalar_third_party_attributable<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&Args<SP>) -> Result<Ret, MaybeAttributableError<ThirdPartyError<SP>>>,
    args: impl TComputeScalarArgs<SP>,
    verification: impl 'static
    + Send
    + Sync
    + Fn(&SP::Verifier, &SessionId<SP>, &AssociatedData<SP>) -> Result<EvidenceVerdict, RuntimeError>,
) -> TComputeScalar<SP, Ret> {
    let node = Node::new(ComputeScalar {
        store_in: ComputedScalarTag::new(name),
        kind: ComputeScalarKind::ThirdPartyAttributable {
            function: ThirdPartyAttributableScalarFunction::new_erased(function),
            verification: ThirdPartyAttributableVerificationFunction::new(verification),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeScalar::new(node)
}

/// Calls `function` for a set of party IDs and saves the results to the mapping slot `name`.
///
/// The set of IDs it is called for is defined by the [`collect`] nodes downstream.
pub fn compute_mapping<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&SP::Verifier, &Args<SP>) -> Result<Ret, UnattributableError>,
    args: impl TComputeMappingArgs<SP>,
) -> TComputeMapping<SP, Ret> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::Simple {
            function: SimpleMappingFunction::Unattributable(UnattributableMappingFunction::new_erased(function)),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Same as [`compute_mapping`], but `function` may result in an error
/// caused by the data provided by the party with the ID it is called for.
pub fn compute_mapping_sender_fallible<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&SP::Verifier, &Args<SP>) -> Result<Ret, MaybeAttributableError<SenderError>>,
    args: impl TComputeMappingArgs<SP>,
) -> TComputeMapping<SP, Ret> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::Simple {
            function: SimpleMappingFunction::SenderAttributable(SenderAttributableMappingFunction::new_erased(
                function,
            )),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Same as [`compute_mapping`], but `function` may use an RNG.
pub fn compute_mapping_with_rng<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static + Send + Sync + Fn(&mut SP::Rng, &SP::Verifier, &Args<SP>) -> Result<Ret, UnattributableError>,
    args: impl TComputeMappingArgs<SP>,
) -> TComputeMapping<SP, Ret> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::Simple {
            function: SimpleMappingFunction::UnattributableWithRng(UnattributableMappingFunctionWithRng::new_erased(
                function,
            )),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Same as [`compute_mapping`], but `function` may result in an error caused by a third party
/// (that is, not the one which whose ID it is called).
pub fn compute_mapping_third_party_fallible<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static
    + Send
    + Sync
    + Fn(&SP::Verifier, &Args<SP>) -> Result<Ret, MaybeAttributableError<ThirdPartyError<SP>>>,
    args: impl TComputeMappingArgs<SP>,
    verification: impl 'static
    + Send
    + Sync
    + Fn(&SP::Verifier, &SessionId<SP>, &AssociatedData<SP>) -> Result<EvidenceVerdict, RuntimeError>,
) -> TComputeMapping<SP, Ret> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::ThirdPartyAttributable {
            function: ThirdPartyAttributableMappingFunction::new_erased(function),
            verification: ThirdPartyAttributableVerificationFunction::new(verification),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Same as [`compute_mapping_sender_fallible`], but in case of sender-attributable error
/// it needs to reveal some additional piece of data to be attached to the evidence.
pub fn compute_mapping_sender_fallible_with_reveal<SP: SessionParameters, Ret: Erasable>(
    name: &str,
    function: impl 'static
    + Send
    + Sync
    + Fn(&SP::Verifier, &Args<SP>) -> Result<Ret, MaybeAttributableError<SenderErrorWithReveal<SP>>>,
    args: impl TComputeMappingArgs<SP>,
    verification: impl 'static
    + Send
    + Sync
    + Fn(&SP::Verifier, &Args<SP>, &AssociatedData<SP>) -> Result<EvidenceVerdict, RuntimeError>,
    verification_args: impl TComputeMappingArgs<SP>,
) -> TComputeMapping<SP, Ret> {
    let node = Node::new(ComputeMapping {
        store_in: ComputedMappingTag::new(name),
        kind: ComputeMappingKind::WithReveal {
            function: SenderAttributableWithRevealMappingFunction::new_erased(function),
            verification: SenderAttributableVerificationFunction::new(verification),
            verification_args: verification_args.erase(),
        },
        args: args.erase(),
        dependencies: Vec::new(),
    });
    TComputeMapping::new(node)
}

/// Creates send/receive channels for a broadcast message with a given name.
///
/// The names must not repeat within a single [`Protocol::build`].
#[must_use]
pub fn broadcast_message<SP, T>(name: &str) -> (BroadcastMessageOut<SP, T>, BroadcastMessageIn<SP, T>)
where
    SP: SessionParameters,
    T: Erasable + Serialize + for<'de> Deserialize<'de>,
{
    let serde_adapter = SerdeAdapter::new::<T>();
    (
        BroadcastMessageOut {
            name: name.into(),
            serde_adapter: serde_adapter.clone(),
            phantom: PhantomData,
        },
        BroadcastMessageIn {
            name: name.into(),
            serde_adapter,
            phantom: PhantomData,
        },
    )
}

/// An output channel for a broadcast message.
#[derive_where::derive_where(Debug)]
pub struct BroadcastMessageOut<SP: SessionParameters, T> {
    name: String,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: Erasable> BroadcastMessageOut<SP, T> {
    /// Broadcasts the scalar data with the type and name defined by this message.
    ///
    /// The target nodes are determined by the group this mapping is collected into.
    pub fn send(
        self,
        scalar: &impl TBroadcastArg<SP, Type = T>,
        destinations: &BTreeSet<SP::Verifier>,
    ) -> Node<SendBC<SP>> {
        let signed_tag = LocalSignedBCTag::new(&self.name);
        let sent_tag = signed_tag.to_broadcast_message_sent();

        let serialize_and_sign = Node::new(SerializeAndSignBC {
            store_in: signed_tag,
            function: SerializeAndSignBCFunction::new(|rng, args| default_serialize_and_sign(rng, None, args)),
            data: scalar.erase(),
            message_name: FullName::new(&self.name),
            serde_adapter: self.serde_adapter,
        });

        Node::new(SendBC {
            store_in: sent_tag,
            data: serialize_and_sign,
            destinations: destinations.clone(),
            dependencies: Vec::new(),
        })
    }
}

/// An input channel for a broadcast message.
#[derive_where::derive_where(Debug)]
pub struct BroadcastMessageIn<SP: SessionParameters, T> {
    name: String,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: Erasable> BroadcastMessageIn<SP, T> {
    /// Returns the result of [`Self::receive`], along with the node containing the original signed value.
    #[must_use]
    pub fn receive_split(self) -> (TReceive<SP, T>, TDeserializeAndCheck<SP, T>) {
        let receive_store_in = RemoteSignedTag::new(&self.name);
        let deserialize_store_in = receive_store_in.to_received();
        let message_name = FullName::new(&self.name);

        let receive = Node::new(Receive {
            store_in: receive_store_in,
            message_name: message_name.clone(),
            phantom: PhantomData,
        });

        let deserialize = Node::new(DeserializeAndCheck {
            store_in: deserialize_store_in,
            function: DeserializeFunction::new(|args| default_deserialize(args, false)),
            data: receive.get_strong_ref(),
            message_name,
            serde_adapter: self.serde_adapter,
        });

        (TReceive::new(receive), TDeserializeAndCheck::new(deserialize))
    }

    /// Returns the node for deserialized and checked message stripped of metadata.
    #[must_use]
    pub fn receive(self) -> TDeserializeAndCheck<SP, T> {
        let (_receive, deserialize) = self.receive_split();
        deserialize
    }
}

/// Creates send/receive channels for a direct message with a given name.
///
/// The names must not repeat within a single [`Protocol::build`].
#[must_use]
pub fn direct_message<SP, T>(name: &str) -> (DirectMessageOut<SP, T>, DirectMessageIn<SP, T>)
where
    SP: SessionParameters,
    T: Erasable + Serialize + for<'de> Deserialize<'de>,
{
    let serde_adapter = SerdeAdapter::new::<T>();
    (
        DirectMessageOut {
            name: name.into(),
            serde_adapter: serde_adapter.clone(),
            phantom: PhantomData,
        },
        DirectMessageIn {
            name: name.into(),
            serde_adapter,
            phantom: PhantomData,
        },
    )
}

/// An output channel for a direct message.
#[derive_where::derive_where(Debug)]
pub struct DirectMessageOut<SP: SessionParameters, T> {
    name: String,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: Erasable> DirectMessageOut<SP, T> {
    /// Sends a direct message with the corresponding element from the given mapping,
    /// and with the type and name defined by this message.
    ///
    /// The target nodes are determined by the group this mapping is collected into.
    pub fn send(self, data: &impl TDirectMessageArg<SP, Type = T>) -> Node<SendDM<SP>> {
        let signed_tag = LocalSignedDMTag::new(&self.name);
        let sent_tag = signed_tag.to_direct_message_sent();

        let serialize_and_sign = Node::new(SerializeAndSignDM {
            store_in: signed_tag,
            function: SerializeAndSignDMFunction::new(|rng, id, args| default_serialize_and_sign(rng, Some(id), args)),
            data: data.erase(),
            message_name: FullName::new(&self.name),
            serde_adapter: self.serde_adapter,
        });

        Node::new(SendDM {
            store_in: sent_tag,
            data: serialize_and_sign,
            dependencies: Vec::new(),
        })
    }
}

/// An input channel for a broadcast message.
#[derive_where::derive_where(Debug)]
pub struct DirectMessageIn<SP: SessionParameters, T> {
    name: String,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: Erasable> DirectMessageIn<SP, T> {
    /// Returns the result of [`Self::receive`], along with the node containing the original signed value.
    #[must_use]
    pub fn receive_split(self) -> (TReceive<SP, T>, TDeserializeAndCheck<SP, T>) {
        let receive_store_in = RemoteSignedTag::new(&self.name);
        let deserialize_store_in = receive_store_in.to_received();
        let message_name = FullName::new(&self.name);

        let receive = Node::new(Receive {
            store_in: receive_store_in,
            message_name: message_name.clone(),
            phantom: PhantomData,
        });

        let deserialize = Node::new(DeserializeAndCheck {
            store_in: deserialize_store_in,
            function: DeserializeFunction::new(|args| default_deserialize(args, true)),
            data: receive.get_strong_ref(),
            message_name,
            serde_adapter: self.serde_adapter,
        });

        (TReceive::new(receive), TDeserializeAndCheck::new(deserialize))
    }

    /// Returns the node for deserialized and checked message stripped of metadata.
    #[must_use]
    pub fn receive(self) -> TDeserializeAndCheck<SP, T> {
        let (_receive, deserialize) = self.receive_split();
        deserialize
    }
}

fn default_serialize_and_sign<SP: SessionParameters>(
    rng: &mut SP::Rng,
    destination: Option<&SP::Verifier>,
    args: &SerializeArgs<SP>,
) -> Result<Value, RuntimeError> {
    let serialized_value = args
        .serde_adapter()
        .serialize(args.value())
        .or_with_context(|| format!("Failed to serialize an outgoing value `{}`", args.message_name()))?;
    let signed_value = SignedValue::<SP>::new(
        rng,
        args.signer(),
        args.session_id(),
        args.message_name(),
        destination,
        serialized_value,
    )
    .or_with_context(|| format!("Failed to sign an outgoing value `{}`", args.message_name()))?;
    Ok(Value::new(signed_value))
}

fn default_deserialize<SP: SessionParameters>(
    args: &DeserializeArgs<SP>,
    expect_some_destination: bool,
) -> Result<Value, MaybeAttributableError<SenderError>> {
    let verified_value = args.verified_value()?;

    if expect_some_destination && verified_value.metadata().destination().is_none() {
        return Err(SenderError::new("Expected a direct message, but got a broadcast message").into());
    }

    if !expect_some_destination && verified_value.metadata().destination().is_some() {
        return Err(SenderError::new("Expected a broadcast message, but got a direct message").into());
    }

    let expected_senders = args.expected_senders();

    if !expected_senders.contains(verified_value.source()) {
        return Err(SenderError::new(format!("Expected senders do not include {:?}", verified_value.source())).into());
    }

    let value = args
        .serde_adapter()
        .deserialize(verified_value.serialized_value())
        .map_err(|error| SenderError::new(format!("Failed to deserialize the value: {error}")))?;

    Ok(value)
}

pub(crate) fn collect_erased<SP: SessionParameters>(
    values: CollectArg<SP>,
    group: &impl PartyGroup<SP::Verifier>,
) -> Node<Collect<SP>> {
    let store_in = values.store_in().to_collected(None);
    Node::new(Collect {
        store_in,
        values,
        group: group.clone_box(),
        dependencies: Vec::new(),
    })
}

/// Collects the elements of a mapping node into a scalar node.
pub fn collect<SP: SessionParameters, T: Erasable>(
    values: &impl TCollectArg<SP, Type = T>,
    group: &impl PartyGroup<SP::Verifier>,
) -> TCollect<SP, T> {
    let values = values.erase();
    TCollect::new(collect_erased(values, group))
}

/// Collects the elements of a mapping node into a scalar node.
#[must_use]
pub fn send_all<SP: SessionParameters>(
    values: &Node<SendDM<SP>>,
    destinations: &BTreeSet<SP::Verifier>,
) -> Node<SendAll<SP>> {
    let store_in = values.as_ref().store_in.to_sent_all();
    Node::new(SendAll {
        store_in,
        values: values.get_strong_ref(),
        destinations: destinations.clone(),
    })
}

/// Collects the elements of a mapping node into a scalar node with a given disambiguator.
///
/// Use instead of [`collect`] when you need to collect the same mapping into two different scalars
/// (usng two different groups).
pub fn collect_into<SP: SessionParameters, T: Erasable>(
    disambiguator: &str,
    values: &impl TCollectArg<SP, Type = T>,
    group: &impl PartyGroup<SP::Verifier>,
) -> TCollect<SP, T> {
    let values = values.erase();
    let store_in = values.store_in().to_collected(Some(disambiguator));
    let node = Node::new(Collect {
        store_in,
        values,
        group: group.clone_box(),
        dependencies: Vec::new(),
    });
    TCollect::new(node)
}

/// When `left`, or `right`, or both values are available, merges them into a single scalar value of type [`OneOrBoth`].
pub fn merge_scalars<SP: SessionParameters, L: Erasable, R: Erasable>(
    left: &impl TComputeScalarArg<SP, Type = L>,
    right: &impl TComputeScalarArg<SP, Type = R>,
) -> TMergeScalars<SP, L, R> {
    let left = left.erase();
    let right = right.erase();
    let tag_name = format!("{}-or-{}", left.store_in(), right.store_in());
    let store_in = MergedScalarTag::new(&tag_name);
    let node = Node::new(MergeScalars { store_in, left, right });
    TMergeScalars::new(node)
}

pub trait SubprotocolArgs {
    // TODO: move this to a sealed trait
    fn ids(&self) -> Vec<NodeId>;
}

// TODO: implement for a number of tuples
impl<T1: SubprotocolArg> SubprotocolArgs for (&T1,) {
    fn ids(&self) -> Vec<NodeId> {
        vec![self.0.id()]
    }
}

// TODO: is it better as a `Subprotocol` trait?
// TODO: can we implement it with macros so that `f` took separate arguments and not a tuple?
/// Builds a subgraph and integrates it into the current graph.
///
/// The node names of the graph returned by `f` will be prefixed with `prefix`.
pub fn call_protocol<F, A, B, T>(prefix: &str, f: F, build_data: B, args: A) -> Result<T, RuntimeError>
where
    A: SubprotocolArgs,
    F: Fn(B, A) -> Result<T, RuntimeError>,
    T: SubprotocolOutput,
{
    let argument_ids = args.ids();
    let root = f(build_data, args)?;
    root.tree_with_added_prefix(prefix, &argument_ids)
}
