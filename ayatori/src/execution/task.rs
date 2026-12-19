use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
use core::fmt::Display;

use super::{session::SessionData, storage::Storage};
use crate::{
    entities::{
        AnyTag, ComputedMappingTag, ComputedScalarTag, FullName, MappingTag, MaybeAttributableError, Message,
        MessageId, ReceivedForwardTag, ReceivedTag, RemoteSignedTag, RuntimeError, ScalarTag, SenderError, SentBCTag,
        SentDMTag, SerdeAdapter, SessionId, SignedValue, SpuriousError, Value, VerificationError, VerifiedForwardTag,
        VerifiedValue,
    },
    flat_representation::{
        Action, CheckForwardedAction, CollectAction, ComputeDeserializeElementAction, ComputeMappingElementAction,
        ComputeScalarAction, ComputeSerializeAndSignElementAction, ComputeSerializeAndSignScalarAction,
        DeserializeForwardedAction, FirstOfAction, ForkOutputAction, MergeScalarsAction, OnError, SendBCAction,
        SendDMAction, TransposeForwardedAction,
    },
    traced_error::{Traceable, TraceableResult},
    traits::SessionParameters,
    typed_graph::MakeCollected,
    typed_graph::{
        CallContext, Either, MappingFunction, NonAdversarialError, RngSource, ScalarFunction, Side,
        UnattributableFailure,
    },
};

#[cfg(doc)]
use crate::protocol_user_api::Session;

/// What is needed to turn an action into a task, besides the action itself.
pub(crate) struct TaskContext<'a, SP: SessionParameters> {
    pub(crate) session_id: &'a SessionId<SP>,
    pub(crate) storage: &'a Storage<SP::Verifier>,
    /// The signer and the source of the signing RNGs; `None` when verifying evidence
    /// (where nothing is signed).
    pub(crate) signing: Option<(&'a Arc<SP::Signer>, &'a RngSource<SP>)>,
}

impl<SP: SessionParameters> TaskContext<'_, SP> {
    fn signing(&self) -> Result<(&Arc<SP::Signer>, &RngSource<SP>), RuntimeError> {
        // This can happen if a serialization node somehow ends up in an evidence verification graph.
        self.signing
            .ok_or_else(|| RuntimeError::new("Attempted to sign a value in a session without a signer"))
    }
}

/// The context of a call of the function computing the node stored in `slot`.
fn call_context<SP: SessionParameters>(slot: &impl Display, entry: Option<&SP::Verifier>) -> CallContext<SP> {
    CallContext {
        slot: format!("compute:{slot}"),
        entry: entry.cloned(),
    }
}

/// The context used to derive the RNG for signing the value stored in `slot`.
fn signing_context<SP: SessionParameters>(slot: &impl Display, entry: Option<&SP::Verifier>) -> CallContext<SP> {
    CallContext {
        slot: format!("sign:{slot}"),
        entry: entry.cloned(),
    }
}

#[derive_where::derive_where(Debug)]
struct ComputeScalarTask<SP: SessionParameters> {
    store_in: ComputedScalarTag,
    function: ScalarFunction<SP>,
    args: Vec<Value>,
}

impl<SP: SessionParameters> ComputeScalarTask<SP> {
    fn new(context: &TaskContext<'_, SP>, action: ComputeScalarAction<SP>) -> Result<Self, RuntimeError> {
        let args = context
            .storage
            .get_scalar_args(&action.args)
            .or_with_context(|| format!("Failed to get the arguments for `{}` from storage", action.store_in))?;
        Ok(Self {
            store_in: action.store_in,
            function: action.function,
            args,
        })
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        let context = call_context::<SP>(&self.store_in, None);
        let result = match &self.function {
            ScalarFunction::Infallible(function) => function(&self.args, &context).map_err(Into::into),
            ScalarFunction::Attributable(function) => function(&self.args, &context).map_err(|error| match error {
                MaybeAttributableError::Runtime(error) => TaskError::Runtime(error),
                MaybeAttributableError::Attributable(error) => {
                    let (guilty_party, description) = error.unpack();
                    TaskError::Attributable {
                        guilty_party,
                        description,
                    }
                }
            }),
            ScalarFunction::Unattributable(function) => function(&self.args, &context).map_err(Into::into),
        };
        let store_in = ScalarTag::Computed(self.store_in);
        match result {
            Ok(result) => SessionUpdateEnum::ComputedScalar { store_in, result },
            Err(error) => error.into_update(AnyTag::Scalar(store_in)),
        }
    }
}

#[derive_where::derive_where(Debug)]
struct ComputeElementTask<SP: SessionParameters> {
    store_in: ComputedMappingTag,
    index: SP::Verifier,
    function: MappingFunction<SP>,
    args: Vec<Value>,
    on_error: OnError,
}

impl<SP: SessionParameters> ComputeElementTask<SP> {
    fn new(context: &TaskContext<'_, SP>, action: ComputeMappingElementAction<SP>) -> Result<Self, RuntimeError> {
        let args = context
            .storage
            .get_scalar_or_mapping_args(&action.index, &action.args)
            .or_with_context(|| format!("Failed to get the arguments for `{}` from storage", action.store_in))?;
        Ok(Self {
            store_in: action.store_in,
            index: action.index,
            function: action.function,
            args,
            on_error: action.on_error,
        })
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        let context = call_context::<SP>(&self.store_in, Some(&self.index));
        let index = &self.index;
        let result = match &self.function {
            MappingFunction::Infallible(function) => function(index, &self.args, &context).map_err(Into::into),
            MappingFunction::Provable(function) | MappingFunction::Attributable(function) => {
                function(index, &self.args, &context).map_err(|error| match error {
                    MaybeAttributableError::Runtime(error) => TaskError::Runtime(error),
                    MaybeAttributableError::Attributable(error) => TaskError::Sender(error),
                })
            }
            MappingFunction::Unattributable(function) => function(index, &self.args, &context).map_err(Into::into),
        };
        let store_in = MappingTag::Computed(self.store_in);
        match result {
            Ok(result) => SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index: self.index,
                result,
            },
            Err(TaskError::Sender(error)) => SessionUpdateEnum::SenderError {
                store_in,
                guilty_party: self.index,
                error,
                on_error: self.on_error,
            },
            Err(error) => error.into_update(AnyTag::Mapping(store_in)),
        }
    }
}

#[derive_where::derive_where(Debug)]
struct SignTask<SP: SessionParameters> {
    store_in: AnyTag,
    index: Option<SP::Verifier>,
    signer: Arc<SP::Signer>,
    #[derive_where(skip)]
    rng: SP::Rng,
    session_id: SessionId<SP>,
    message_name: FullName,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    value: Value,
}

impl<SP: SessionParameters> SignTask<SP> {
    fn new_scalar(
        context: &TaskContext<'_, SP>,
        action: ComputeSerializeAndSignScalarAction<SP>,
    ) -> Result<Self, RuntimeError> {
        let value = context
            .storage
            .get_scalar(&action.data)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        let (signer, rng_source) = context.signing()?;
        let rng = rng_source.derive(&signing_context::<SP>(&action.store_in, None))?;
        Ok(Self {
            store_in: AnyTag::Scalar(action.store_in.into()),
            index: None,
            signer: signer.clone(),
            rng,
            session_id: context.session_id.clone(),
            message_name: action.message_name,
            serde_adapter: action.serde_adapter,
            value,
        })
    }

    fn new_element(
        context: &TaskContext<'_, SP>,
        action: ComputeSerializeAndSignElementAction<SP>,
    ) -> Result<Self, RuntimeError> {
        let value = context
            .storage
            .get_elem(&action.data, &action.index)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        let (signer, rng_source) = context.signing()?;
        let rng = rng_source.derive(&signing_context::<SP>(&action.store_in, Some(&action.index)))?;
        Ok(Self {
            store_in: AnyTag::Mapping(action.store_in.into()),
            index: Some(action.index),
            signer: signer.clone(),
            rng,
            session_id: context.session_id.clone(),
            message_name: action.message_name,
            serde_adapter: action.serde_adapter,
            value,
        })
    }

    fn sign(&mut self) -> Result<Value, RuntimeError> {
        let serialized = self.serde_adapter.serialize(&self.value)?;
        let signed_value = SignedValue::new(
            &mut self.rng,
            self.signer.as_ref(),
            &self.session_id,
            &self.message_name,
            self.index.as_ref(),
            serialized,
        )?;
        Ok(Value::new(signed_value))
    }

    fn execute(mut self) -> SessionUpdateEnum<SP> {
        let result = match self.sign() {
            Ok(result) => result,
            Err(error) => {
                return SessionUpdateEnum::RuntimeError(
                    error.with_context(format!("Failed to sign an outgoing value `{}`", self.store_in)),
                );
            }
        };
        match (self.store_in, self.index) {
            (AnyTag::Scalar(store_in), _) => SessionUpdateEnum::ComputedScalar { store_in, result },
            (AnyTag::Mapping(store_in), Some(index)) => SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index,
                result,
            },
            (AnyTag::Mapping(store_in), None) => {
                SessionUpdateEnum::RuntimeError(RuntimeError::new(format!("Missing the entry ID for `{store_in}`")))
            }
        }
    }
}

#[derive_where::derive_where(Debug)]
struct DeserializeElementTask<SP: SessionParameters> {
    store_in: ReceivedTag,
    index: SP::Verifier,
    value: Value,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    expected_senders: BTreeSet<SP::Verifier>,
    is_direct: bool,
    on_error: OnError,
}

impl<SP: SessionParameters> DeserializeElementTask<SP> {
    fn new(context: &TaskContext<'_, SP>, action: ComputeDeserializeElementAction<SP>) -> Result<Self, RuntimeError> {
        let value = context
            .storage
            .get_elem(&action.data.into(), &action.index)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        Ok(Self {
            store_in: action.store_in,
            index: action.index,
            value,
            serde_adapter: action.serde_adapter,
            expected_senders: action.expected_senders,
            is_direct: action.is_direct,
            on_error: action.on_error,
        })
    }

    fn deserialize(&self) -> Result<Value, MaybeAttributableError<SenderError>> {
        let verified_value = self.value.downcast_ref::<VerifiedValue<SP>>()?;

        match (self.is_direct, verified_value.metadata().destination()) {
            (true, None) => {
                return Err(SenderError::new("Expected a direct message, but got a broadcast message").into());
            }
            (false, Some(_)) => {
                return Err(SenderError::new("Expected a broadcast message, but got a direct message").into());
            }
            _ => {}
        }

        if !self.expected_senders.contains(verified_value.source()) {
            return Err(
                SenderError::new(format!("Expected senders do not include {:?}", verified_value.source())).into(),
            );
        }

        let value = self
            .serde_adapter
            .deserialize(verified_value.serialized_value())
            .map_err(|error| SenderError::new(format!("Failed to deserialize the value: {error}")))?;

        Ok(value)
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        let result = self.deserialize();
        let store_in = MappingTag::Received(self.store_in);
        match result {
            Ok(result) => SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index: self.index,
                result,
            },
            Err(MaybeAttributableError::Runtime(error)) => SessionUpdateEnum::RuntimeError(error),
            Err(MaybeAttributableError::Attributable(error)) => SessionUpdateEnum::SenderError {
                store_in,
                guilty_party: self.index,
                error,
                on_error: self.on_error,
            },
        }
    }
}

/// Checks that `value` is an authentic message `original_label` sent by `sender` to `forwarder` in this session.
///
/// Used both when receiving forwarded messages (where a failure is blamed on the forwarder)
/// and when verifying the forwarded values that are a part of the evidence.
pub(crate) fn check_forwarded_value<SP: SessionParameters>(
    value: &SignedValue<SP>,
    sender: &SP::Verifier,
    forwarder: &SP::Verifier,
    original_label: &FullName,
    session_id: &SessionId<SP>,
) -> Result<(), String> {
    if value.source() != sender {
        return Err(format!(
            "The value attributed to {sender:?} is signed by {:?}",
            value.source()
        ));
    }
    let metadata = value.metadata();
    if metadata.full_name() != original_label {
        return Err(format!(
            "Expected a value `{original_label}`, got `{}`",
            metadata.full_name()
        ));
    }
    if metadata.destination() != Some(forwarder) {
        return Err(format!(
            "Expected a value sent to {forwarder:?}, got one sent to {:?}",
            metadata.destination()
        ));
    }
    if metadata.session_id() != session_id {
        return Err("The value belongs to a different session".into());
    }
    if !value.is_signature_correct() {
        return Err(format!("Invalid signature on the value from {sender:?}"));
    }
    Ok(())
}

/// The values forwarded by one party, keyed by the original sender.
pub(crate) type ForwardedBundle<SP> = BTreeMap<<SP as SessionParameters>::Verifier, SignedValue<SP>>;

#[derive_where::derive_where(Debug)]
struct CheckForwardedTask<SP: SessionParameters> {
    store_in: VerifiedForwardTag,
    index: SP::Verifier,
    value: Value,
    original_label: FullName,
    senders: BTreeSet<SP::Verifier>,
    session_id: SessionId<SP>,
    on_error: OnError,
}

impl<SP: SessionParameters> CheckForwardedTask<SP> {
    fn new(context: &TaskContext<'_, SP>, action: CheckForwardedAction<SP>) -> Result<Self, RuntimeError> {
        let value = context
            .storage
            .get_elem(&action.data.into(), &action.index)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        Ok(Self {
            store_in: action.store_in,
            index: action.index,
            value,
            original_label: action.original_label,
            senders: action.senders,
            session_id: context.session_id.clone(),
            on_error: action.on_error,
        })
    }

    fn check(&self) -> Result<(), MaybeAttributableError<SenderError>> {
        let bundle = self.value.downcast_ref::<ForwardedBundle<SP>>()?;
        let keys = bundle.keys().cloned().collect::<BTreeSet<_>>();
        if keys != self.senders {
            return Err(SenderError::new(format!(
                "Expected forwarded values from {:?}, got from {keys:?}",
                self.senders
            ))
            .into());
        }
        for (sender, value) in bundle {
            check_forwarded_value(value, sender, &self.index, &self.original_label, &self.session_id)
                .map_err(SenderError::new)?;
        }
        Ok(())
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        let store_in = MappingTag::VerifiedForward(self.store_in.clone());
        match self.check() {
            Ok(()) => SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index: self.index,
                result: self.value,
            },
            Err(MaybeAttributableError::Runtime(error)) => SessionUpdateEnum::RuntimeError(error),
            Err(MaybeAttributableError::Attributable(error)) => SessionUpdateEnum::SenderError {
                store_in,
                guilty_party: self.index,
                error,
                on_error: self.on_error,
            },
        }
    }
}

/// Extracts the values sent by `index` from the collected verified forwarded messages,
/// keyed by the forwarder.
fn transpose_forwarded<SP: SessionParameters>(
    storage: &Storage<SP::Verifier>,
    action: TransposeForwardedAction<SP>,
) -> Result<SessionUpdateEnum<SP>, RuntimeError> {
    let collected = storage
        .get_scalar(&action.data)
        .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
    let collected = collected
        .downcast_ref::<BTreeMap<SP::Verifier, Value>>()
        .or_with_context(|| format!("Failed to downcast the argument for `{}`", action.store_in))?;
    let mut result = ForwardedBundle::<SP>::new();
    for (forwarder, bundle) in collected {
        let bundle = bundle
            .downcast_ref::<ForwardedBundle<SP>>()
            .or_with_context(|| format!("Failed to downcast a forwarded bundle for `{}`", action.store_in))?;
        // Checked by `check-forwarded`, so this should not happen.
        let value = bundle.get(&action.index).ok_or_else(|| {
            RuntimeError::new(format!(
                "Missing the value from {:?} forwarded by {forwarder:?} for `{}`",
                action.index, action.store_in
            ))
        })?;
        result.insert(forwarder.clone(), value.clone());
    }
    Ok(SessionUpdateEnum::ComputedMappingElement {
        store_in: MappingTag::TransposedForward(action.store_in),
        index: action.index,
        result: Value::new(result),
    })
}

#[derive_where::derive_where(Debug)]
struct DeserializeForwardedTask<SP: SessionParameters> {
    store_in: ReceivedForwardTag,
    index: SP::Verifier,
    value: Value,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    make: MakeCollected<SP>,
    on_error: OnError,
}

impl<SP: SessionParameters> DeserializeForwardedTask<SP> {
    fn new(context: &TaskContext<'_, SP>, action: DeserializeForwardedAction<SP>) -> Result<Self, RuntimeError> {
        let value = context
            .storage
            .get_elem(&action.data.into(), &action.index)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        Ok(Self {
            store_in: action.store_in,
            index: action.index,
            value,
            serde_adapter: action.serde_adapter,
            make: action.make,
            on_error: action.on_error,
        })
    }

    fn deserialize(&self) -> Result<Value, MaybeAttributableError<SenderError>> {
        let bundle = self.value.downcast_ref::<ForwardedBundle<SP>>()?;
        let entries = bundle
            .iter()
            .map(|(forwarder, value)| {
                let value = self
                    .serde_adapter
                    .deserialize(value.serialized_value())
                    .map_err(|error| {
                        SenderError::new(format!(
                            "Failed to deserialize the value forwarded by {forwarder:?}: {error}"
                        ))
                    })?;
                Ok((forwarder.clone(), value))
            })
            .collect::<Result<BTreeMap<_, _>, MaybeAttributableError<SenderError>>>()?;
        Ok((self.make)(entries)?)
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        let store_in = MappingTag::ReceivedForward(self.store_in.clone());
        match self.deserialize() {
            Ok(result) => SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index: self.index,
                result,
            },
            Err(MaybeAttributableError::Runtime(error)) => SessionUpdateEnum::RuntimeError(error),
            Err(MaybeAttributableError::Attributable(error)) => SessionUpdateEnum::SenderError {
                store_in,
                guilty_party: self.index,
                error,
                on_error: self.on_error,
            },
        }
    }
}

/// Marks a `first-of` node as available (it has no value of its own).
fn first_of<SP: SessionParameters>(action: FirstOfAction) -> SessionUpdateEnum<SP> {
    SessionUpdateEnum::ComputedScalar {
        store_in: ScalarTag::FirstOf(action.store_in),
        result: Value::new(()),
    }
}

/// Errors of user functions, unified.
enum TaskError<SP: SessionParameters> {
    Runtime(RuntimeError),
    Spurious(SpuriousError),
    Unattributable(String),
    Attributable {
        guilty_party: SP::Verifier,
        description: String,
    },
    Sender(SenderError),
}

impl<SP: SessionParameters> TaskError<SP> {
    fn into_update(self, store_in: AnyTag) -> SessionUpdateEnum<SP> {
        match self {
            Self::Runtime(error) => SessionUpdateEnum::RuntimeError(error),
            Self::Spurious(error) => SessionUpdateEnum::SpuriousError { store_in, error },
            Self::Unattributable(description) => SessionUpdateEnum::UnattributableFailure { store_in, description },
            Self::Attributable {
                guilty_party,
                description,
            } => SessionUpdateEnum::AttributableError {
                store_in,
                guilty_party,
                description,
            },
            // Only produced by mapping functions, which handle it themselves.
            Self::Sender(error) => SessionUpdateEnum::RuntimeError(RuntimeError::new(format!(
                "Unexpected sender error for `{store_in}`: {error}"
            ))),
        }
    }
}

impl<SP: SessionParameters> From<NonAdversarialError> for TaskError<SP> {
    fn from(source: NonAdversarialError) -> Self {
        match source {
            NonAdversarialError::Runtime(error) => Self::Runtime(error),
            NonAdversarialError::Spurious(error) => Self::Spurious(error),
        }
    }
}

impl<SP: SessionParameters> From<UnattributableFailure> for TaskError<SP> {
    fn from(source: UnattributableFailure) -> Self {
        match source {
            UnattributableFailure::Runtime(error) => Self::Runtime(error),
            UnattributableFailure::Spurious(error) => Self::Spurious(error),
            UnattributableFailure::Failure(description) => Self::Unattributable(description),
        }
    }
}

/// Takes the value of one side of a fork.
fn fork_output<SP: SessionParameters>(
    storage: &Storage<SP::Verifier>,
    action: ForkOutputAction,
) -> Result<SessionUpdateEnum<SP>, RuntimeError> {
    let value = storage
        .get_scalar(&action.fork.into())
        .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
    let value = value
        .downcast_ref::<Either<Value, Value>>()
        .or_with_context(|| format!("Failed to downcast the fork value for `{}`", action.store_in))?;
    let result = match (value, action.side) {
        (Either::Left(value), Side::Left) | (Either::Right(value), Side::Right) => value.clone(),
        // The fork returned the other side, so this node will never have a value.
        _ => return Ok(SessionUpdateEnum::NoActionNeeded),
    };
    Ok(SessionUpdateEnum::ComputedScalar {
        store_in: action.store_in.into(),
        result,
    })
}

/// Takes the value of whichever side of the merge is ready.
fn merge<SP: SessionParameters>(
    storage: &Storage<SP::Verifier>,
    action: MergeScalarsAction,
) -> Result<SessionUpdateEnum<SP>, RuntimeError> {
    let (side, value) = storage
        .get_either(&action.left, &action.right)
        .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
    let result = (action.make)(side, value).or_with_context(|| format!("Failed to merge `{}`", action.store_in))?;
    Ok(SessionUpdateEnum::ComputedScalar {
        store_in: action.store_in.into(),
        result,
    })
}

/// Collects the ready entries of a mapping.
fn collect<SP: SessionParameters>(
    storage: &Storage<SP::Verifier>,
    action: CollectAction<SP>,
) -> Result<SessionUpdateEnum<SP>, RuntimeError> {
    let entries = storage
        .get_entries(&action.values, &action.sources)
        .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
    let result = (action.make)(entries).or_with_context(|| format!("Failed to collect `{}`", action.store_in))?;
    Ok(SessionUpdateEnum::ComputedScalar {
        store_in: action.store_in,
        result,
    })
}

/// An object enapsulating a task of sending message(s).
///
/// Can be converted into different types of messages, depending on what transport capabilities are available.
#[derive_where::derive_where(Debug)]
pub struct SendTask<SP: SessionParameters> {
    kind: SendTaskKind<SP>,
    direct_messages: BTreeMap<SP::Verifier, SignedValue<SP>>,
    broadcast_messages: Vec<(BTreeSet<SP::Verifier>, SignedValue<SP>)>,
}

#[derive_where::derive_where(Debug)]
enum SendTaskKind<SP: SessionParameters> {
    BroadcastMessage {
        store_in: SentBCTag,
    },
    DirectMessage {
        store_in: SentDMTag,
        destination: SP::Verifier,
    },
}

impl<SP: SessionParameters> SendTaskKind<SP> {
    fn into_update(self) -> SessionUpdate<SP> {
        SessionUpdate(match self {
            Self::BroadcastMessage { store_in } => SessionUpdateEnum::SentBC { store_in },
            Self::DirectMessage { store_in, destination } => SessionUpdateEnum::SentDM { store_in, destination },
        })
    }
}

impl<SP: SessionParameters> SendTask<SP> {
    fn from_send_bc_action(storage: &Storage<SP::Verifier>, action: SendBCAction<SP>) -> Result<Self, RuntimeError> {
        let value = storage
            .get_scalar(&ScalarTag::from(action.to_send))
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        let signed_value = value
            .downcast::<SignedValue<SP>>()
            .or_with_context(|| "Failed to downcast the value to be sent".into())?;
        Ok(Self {
            kind: SendTaskKind::BroadcastMessage {
                store_in: action.store_in,
            },
            direct_messages: BTreeMap::new(),
            broadcast_messages: vec![(action.destinations, signed_value)],
        })
    }

    fn from_send_dm_action(storage: &Storage<SP::Verifier>, action: SendDMAction<SP>) -> Result<Self, RuntimeError> {
        let value = storage
            .get_elem(&MappingTag::from(action.to_send), &action.destination)
            .or_with_context(|| format!("Failed to get the argument for `{}` from storage", action.store_in))?;
        let signed_value = value
            .downcast::<SignedValue<SP>>()
            .or_with_context(|| "Failed to downcast the value to be sent".into())?;
        Ok(Self {
            kind: SendTaskKind::DirectMessage {
                store_in: action.store_in,
                destination: action.destination.clone(),
            },
            direct_messages: [(action.destination, signed_value)].into(),
            broadcast_messages: Vec::new(),
        })
    }

    /// Converts the task into separated broadcasts and direct messages.
    #[expect(clippy::type_complexity)]
    pub fn into_bcs_and_dms(
        self,
    ) -> Result<
        (
            SessionUpdate<SP>,
            Vec<(BTreeSet<SP::Verifier>, Message<SP>)>,
            BTreeMap<SP::Verifier, Message<SP>>,
        ),
        RuntimeError,
    > {
        let update = self.kind.into_update();
        let dms = self
            .direct_messages
            .into_iter()
            .map(|(destination, value)| Message::new(vec![value]).map(|message| (destination, message)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let bcs = self
            .broadcast_messages
            .into_iter()
            .map(|(destinations, value)| Message::new(vec![value]).map(|message| (destinations, message)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((update, bcs, dms))
    }

    /// Converts the task into purely direct messages for each destination.
    #[expect(clippy::type_complexity)]
    pub fn into_dms(self) -> Result<(SessionUpdate<SP>, BTreeMap<SP::Verifier, Message<SP>>), RuntimeError> {
        let update = self.kind.into_update();
        let mut result = self
            .direct_messages
            .into_iter()
            .map(|(destination, value)| (destination, vec![value]))
            .collect::<BTreeMap<_, _>>();

        for (destinations, value) in self.broadcast_messages {
            for destination in destinations {
                result.entry(destination).or_default().push(value.clone());
            }
        }

        let dms = result
            .into_iter()
            .map(|(destination, values)| Message::new(values).map(|message| (destination, message)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;

        Ok((update, dms))
    }
}

impl<SP: SessionParameters> From<SendTask<SP>> for Task<SP> {
    fn from(source: SendTask<SP>) -> Self {
        Self::Send(source)
    }
}

#[derive_where::derive_where(Debug)]
pub(crate) struct PreprocessMessageTask<SP: SessionParameters> {
    session_data: Arc<SessionData<SP>>,
    message_id: MessageId<SP>,
    signed_value: SignedValue<SP>,
}

impl<SP: SessionParameters> PreprocessMessageTask<SP> {
    pub fn new(session_data: &Arc<SessionData<SP>>, message_id: MessageId<SP>, signed_value: SignedValue<SP>) -> Self {
        Self {
            session_data: session_data.clone(),
            message_id,
            signed_value,
        }
    }

    fn execute(self) -> SessionUpdateEnum<SP> {
        // Before storing the value in the database, we check for the failures that are unattributable at this level.
        // In case of a failure all we can do is report the message ID and let the user deal with it
        // if their transport protocol allows it.

        // TODO (#60): reject messages from already banned nodes

        let source = self.signed_value.source().clone();

        // Check that the value is from one of the session participants.
        // If it is not, even if we detect something provably wrong with it,
        // the proof will be useless.
        if !self.session_data.participants.contains(self.signed_value.source()) {
            return SessionUpdateEnum::MessageError {
                message_id: self.message_id,
                description: format!("A sender {source:?} is not one of the participants"),
            };
        }

        // This is just a pre-check for the errors that are not attributable to the sender.
        // We will check that Some/None variant of the destination matches
        // whether we expected a broadcast or a direct message during deserealization,
        // because then the failure will be attributable and provable.
        if let Some(destination) = self.signed_value.metadata().destination() {
            // Check that the message is addressed to a correct destination (one that this node manages).
            // If it is not, it may be a replay attack.
            if !self.session_data.local_participants.contains(destination) {
                return SessionUpdateEnum::MessageError {
                    message_id: self.message_id,
                    description: format!(
                        "A destination {:?} is not one of the local participants",
                        self.signed_value.metadata().destination()
                    ),
                };
            }
        }

        // Check that the value belongs to the this session.
        // If it does not, it may be a replay attack.
        if self.signed_value.metadata().session_id() != &self.session_data.id {
            return SessionUpdateEnum::MessageError {
                message_id: self.message_id,
                description: "Invalid session ID".into(),
            };
        }

        // Verify the value signature.
        let verified_value = match self.signed_value.verify(&self.message_id) {
            Ok(value) => value,
            Err(VerificationError::Runtime(error)) => return SessionUpdateEnum::RuntimeError(error),
            Err(VerificationError::SignatureMismatch) => {
                return SessionUpdateEnum::MessageError {
                    message_id: self.message_id.clone(),
                    description: format!("Verification error for a message from {source:?}"),
                };
            }
        };

        let store_in = RemoteSignedTag::new_with_full_name(verified_value.metadata().full_name());
        let value = Value::new(verified_value);

        SessionUpdateEnum::Preprocessed {
            store_in: MappingTag::RemoteSigned(store_in),
            source,
            value,
        }
    }
}

#[derive_where::derive_where(Debug)]
enum DeterministicTaskEnum<SP: SessionParameters> {
    ComputeScalar(ComputeScalarTask<SP>),
    ComputeElement(ComputeElementTask<SP>),
    Sign(SignTask<SP>),
    DeserializeElement(DeserializeElementTask<SP>),
    CheckForwarded(CheckForwardedTask<SP>),
    DeserializeForwarded(DeserializeForwardedTask<SP>),
    PreprocessMessage(PreprocessMessageTask<SP>),
    /// The result is already known (a merge, a collect, a fork output, a transpose, or a `first-of`),
    /// and only has to be stored.
    Ready(SessionUpdateEnum<SP>),
}

/// An object encapsulating a computation.
///
/// The result does not depend on when or where the task is executed:
/// if randomness is needed, the RNG is derived deterministically from the session's random seed.
#[derive_where::derive_where(Debug)]
pub struct DeterministicTask<SP: SessionParameters>(DeterministicTaskEnum<SP>);

impl<SP: SessionParameters> DeterministicTask<SP> {
    /// Executes the task and returns a result to be passed back to the session.
    pub fn execute(self) -> SessionUpdate<SP> {
        SessionUpdate(match self.0 {
            DeterministicTaskEnum::ComputeScalar(task) => task.execute(),
            DeterministicTaskEnum::ComputeElement(task) => task.execute(),
            DeterministicTaskEnum::Sign(task) => task.execute(),
            DeterministicTaskEnum::DeserializeElement(task) => task.execute(),
            DeterministicTaskEnum::CheckForwarded(task) => task.execute(),
            DeterministicTaskEnum::DeserializeForwarded(task) => task.execute(),
            DeterministicTaskEnum::PreprocessMessage(task) => task.execute(),
            DeterministicTaskEnum::Ready(update) => update,
        })
    }
}

impl<SP: SessionParameters> From<DeterministicTaskEnum<SP>> for Task<SP> {
    fn from(source: DeterministicTaskEnum<SP>) -> Self {
        Self::Deterministic(DeterministicTask(source))
    }
}

impl<SP: SessionParameters> From<PreprocessMessageTask<SP>> for Task<SP> {
    fn from(source: PreprocessMessageTask<SP>) -> Self {
        DeterministicTaskEnum::PreprocessMessage(source).into()
    }
}

/// A session task to be executed.
#[derive_where::derive_where(Debug)]
pub enum Task<SP: SessionParameters> {
    /// Send an outgoing message.
    Send(SendTask<SP>),
    /// Perform a computation.
    Deterministic(DeterministicTask<SP>),
}

impl<SP: SessionParameters> Task<SP> {
    pub(crate) fn from_action(context: &TaskContext<'_, SP>, action: Action<SP>) -> Result<Self, RuntimeError> {
        let storage = context.storage;
        let task = match action {
            Action::ComputeScalar(action) => {
                DeterministicTaskEnum::ComputeScalar(ComputeScalarTask::new(context, action)?)
            }
            Action::ForkOutput(action) => DeterministicTaskEnum::Ready(fork_output(storage, action)?),
            Action::ComputeMappingElement(action) => {
                DeterministicTaskEnum::ComputeElement(ComputeElementTask::new(context, action)?)
            }
            Action::ComputeSerializeAndSignScalar(action) => {
                DeterministicTaskEnum::Sign(SignTask::new_scalar(context, action)?)
            }
            Action::ComputeSerializeAndSignElement(action) => {
                DeterministicTaskEnum::Sign(SignTask::new_element(context, action)?)
            }
            Action::ComputeDeserializeElement(action) => {
                DeterministicTaskEnum::DeserializeElement(DeserializeElementTask::new(context, action)?)
            }
            Action::SendBC(action) => return Ok(SendTask::from_send_bc_action(storage, action)?.into()),
            Action::SendDM(action) => return Ok(SendTask::from_send_dm_action(storage, action)?.into()),
            Action::Collect(action) => DeterministicTaskEnum::Ready(collect(storage, action)?),
            Action::MergeScalar(action) => DeterministicTaskEnum::Ready(merge(storage, action)?),
            Action::CheckForwarded(action) => {
                DeterministicTaskEnum::CheckForwarded(CheckForwardedTask::new(context, action)?)
            }
            Action::TransposeForwarded(action) => DeterministicTaskEnum::Ready(transpose_forwarded(storage, action)?),
            Action::DeserializeForwarded(action) => {
                DeterministicTaskEnum::DeserializeForwarded(DeserializeForwardedTask::new(context, action)?)
            }
            Action::FirstOf(action) => DeterministicTaskEnum::Ready(first_of(action)),
        };
        Ok(task.into())
    }
}

/// The result of executing a task, to be passed to [`Session::with_update`].
#[derive_where::derive_where(Debug)]
pub struct SessionUpdate<SP: SessionParameters>(SessionUpdateEnum<SP>);

impl<SP: SessionParameters> SessionUpdate<SP> {
    pub(crate) fn into_inner(self) -> SessionUpdateEnum<SP> {
        self.0
    }

    /// Creates an update that, when applied, bans a party internally,
    /// resulting in all of its messages and values calculated from them being discarded,
    /// and new messages ignored.
    pub fn ban_party(party_id: SP::Verifier, reason: impl Into<String>) -> Self {
        Self(SessionUpdateEnum::ExternalBan {
            party_id,
            reason: reason.into(),
        })
    }

    /// Creates an update that adds a newly received message to the session.
    ///
    /// The user is expected to remember the passed `id` and associate it with the external sender,
    /// so that measure can be taken in case the message turns out to be malformed.
    pub fn add_message(id: MessageId<SP>, message: Message<SP>) -> Self {
        Self(SessionUpdateEnum::Received { id, message })
    }
}

#[derive_where::derive_where(Debug)]
pub(crate) enum SessionUpdateEnum<SP: SessionParameters> {
    NoActionNeeded,
    SentBC {
        store_in: SentBCTag,
    },
    SentDM {
        store_in: SentDMTag,
        destination: SP::Verifier,
    },
    Received {
        id: MessageId<SP>,
        message: Message<SP>,
    },
    ComputedScalar {
        store_in: ScalarTag,
        result: Value,
    },
    ComputedMappingElement {
        store_in: MappingTag,
        index: SP::Verifier,
        result: Value,
    },
    Preprocessed {
        store_in: MappingTag,
        source: SP::Verifier,
        value: Value,
    },
    RuntimeError(RuntimeError),
    SpuriousError {
        store_in: AnyTag,
        error: SpuriousError,
    },
    /// A failure of an `sf-u`/`mf-u` function: cannot be blamed on anyone, and the session cannot continue.
    UnattributableFailure {
        store_in: AnyTag,
        description: String,
    },
    /// A failure of a mapping function (or a deserialization) blamed on the party whose entry was computed.
    SenderError {
        store_in: MappingTag,
        guilty_party: SP::Verifier,
        error: SenderError,
        on_error: OnError,
    },
    /// A failure of an `sf-a` function: blamed on a party, but without evidence.
    AttributableError {
        store_in: AnyTag,
        guilty_party: SP::Verifier,
        description: String,
    },
    MessageError {
        message_id: MessageId<SP>,
        description: String,
    },
    ExternalBan {
        party_id: SP::Verifier,
        reason: String,
    },
}
