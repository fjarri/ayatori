use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt::{self, Display},
    marker::PhantomData,
};

use itertools::Itertools;
use signature::Keypair;

use super::{
    evidence::{ConflictingMessagesEvidence, Evidence, EvidenceKind, ForwardedEvidence, SenderErrorEvidence},
    storage::Storage,
    task::{ForwardedBundle, PreprocessMessageTask, SessionUpdate, SessionUpdateEnum, Task, TaskContext},
};
#[cfg(feature = "dev")]
use crate::dev::Replacement;
use crate::{
    entities::{
        AnyTag, Erasable, MappingTag, Message, MessageId, RemoteSignedTag, RuntimeError, ScalarTag, SessionId,
        SignedValue, SpuriousError, Value, VerifiedValue,
    },
    flat_representation::{EvidenceSource, OnError, Ruleset, RulesetStateChange},
    graph_representation::{NodeRef, RngSource},
    traced_error::{Traceable, TraceableResult},
    traits::{BuildContext, Protocol, SessionParameters},
};

#[derive_where::derive_where(Debug)]
pub(crate) struct SessionData<SP: SessionParameters> {
    pub(crate) id: SessionId<SP>,
    pub(crate) participants: BTreeSet<SP::Verifier>,
    pub(crate) local_participants: BTreeSet<SP::Verifier>,
}

/// Builds the graph of the protocol `P` for the party `verifier`, returning the output node.
pub(crate) fn build_graph<SP, P>(
    verifier: &SP::Verifier,
    shared_data: &P::SharedData,
) -> Result<NodeRef<SP>, RuntimeError>
where
    SP: SessionParameters,
    P: Protocol<SP>,
{
    let output = P::build(&BuildContext::new(verifier), shared_data)?;
    Ok(output.node.node)
}

/// A state of a protocol being executed.
#[derive_where::derive_where(Debug)]
pub struct Session<SP: SessionParameters, P: Protocol<SP>> {
    ruleset: Ruleset<SP>,
    storage: Storage<SP::Verifier>,
    signer: Arc<SP::Signer>,
    rng_source: RngSource<SP>,
    verifier: SP::Verifier,
    data: Arc<SessionData<SP>>,
    provable_errors: BTreeMap<SP::Verifier, Evidence<SP, P>>,
    attributable_errors: BTreeMap<SP::Verifier, String>,
    external_bans: BTreeMap<SP::Verifier, String>,
    preprocessing_tasks: Vec<PreprocessMessageTask<SP>>,
    phantom: PhantomData<fn() -> P>,
}

impl<SP, P> Session<SP, P>
where
    SP: SessionParameters,
    P: Protocol<SP>,
{
    /// Creates a new session with the given party identity (signer), and session ID.
    ///
    /// `rng` is only used to create the session's random seed; all the randomness used during the execution
    /// (by the protocol functions, and for signing) is derived from it.
    pub fn new(
        rng: &mut SP::Rng,
        id: SessionId<SP>,
        signer: SP::Signer,
        private_data: &P::PrivateData,
        shared_data: &P::SharedData,
    ) -> Result<Self, RuntimeError> {
        Self::new_inner(rng, id, signer, private_data, shared_data, |_ruleset| Ok(()))
    }

    /// Creates a new session applying some replacements to the node functions (for testing purposes).
    #[cfg(feature = "dev")]
    pub fn new_with_replacements(
        rng: &mut SP::Rng,
        id: SessionId<SP>,
        signer: SP::Signer,
        private_data: &P::PrivateData,
        shared_data: &P::SharedData,
        replacements: &[&Replacement<SP>],
    ) -> Result<Self, RuntimeError> {
        Self::new_inner(rng, id, signer, private_data, shared_data, |ruleset| {
            for replacement in replacements {
                replacement
                    .apply(ruleset)
                    .or_with_context(|| format!("Failed to apply {replacement:?}"))?;
            }
            Ok(())
        })
    }

    fn new_inner(
        rng: &mut SP::Rng,
        id: SessionId<SP>,
        signer: SP::Signer,
        private_data: &P::PrivateData,
        shared_data: &P::SharedData,
        modify_ruleset: impl FnOnce(&mut Ruleset<SP>) -> Result<(), RuntimeError>,
    ) -> Result<Self, RuntimeError> {
        let verifier = signer.verifying_key();
        let output_node = build_graph::<SP, P>(&verifier, shared_data)
            .or_with_context(|| "Failed to build the protocol graph".into())?;
        let mut ruleset = Ruleset::new(&output_node).or_with_context(|| "Failed to build the ruleset".into())?;
        modify_ruleset(&mut ruleset)?;

        let participants = P::all_participants(shared_data);
        let local_participants = BTreeSet::from([verifier.clone()]);
        let data = Arc::new(SessionData {
            id,
            participants,
            local_participants,
        });

        let rng_source = RngSource::new(rng).or_with_context(|| "Failed to create the session's random seed".into())?;

        let mut session = Self {
            ruleset,
            storage: Storage::new(),
            signer: Arc::new(signer),
            rng_source,
            verifier,
            data,
            provable_errors: BTreeMap::new(),
            attributable_errors: BTreeMap::new(),
            external_bans: BTreeMap::new(),
            preprocessing_tasks: Vec::new(),
            phantom: PhantomData,
        };

        let secret_inputs = P::make_secret_inputs(private_data).into_inner();
        session
            .fill_inputs(&secret_inputs)
            .or_with_context(|| "Failed to associate protocol inputs with the input nodes".into())?;

        Ok(session)
    }

    fn fill_inputs(&mut self, secret_inputs: &BTreeMap<String, Value>) -> Result<(), RuntimeError> {
        let required = self.ruleset.secret_inputs().clone();

        // Note: we are allowing some secret inputs to be unused.
        let missing = required
            .keys()
            .filter(|name| !secret_inputs.contains_key(*name))
            .join(", ");
        if !missing.is_empty() {
            return Err(RuntimeError::new(format!(
                "Some secret inputs required by the graph are not given: {missing}",
            )));
        }

        let mut values = self.ruleset.public_values().to_vec();
        for (name, store_in) in required {
            // Checked above.
            let value = secret_inputs
                .get(&name)
                .ok_or_else(|| RuntimeError::new(format!("Secret input `{name}` is not given")))?;
            values.push((store_in.into(), value.clone()));
        }
        if let Some(store_in) = self.ruleset.rng_slot() {
            values.push((store_in.clone().into(), Value::new(self.rng_source.clone())));
        }

        for (store_in, value) in values {
            // Inputs cannot be outputs (the output is a computed node), and cannot make collects unsatisfiable.
            let _state_change = self
                .add_scalar(&store_in, value)
                .or_with_context(|| format!("Failed to add the input `{store_in}` to the storage"))?;
        }

        Ok(())
    }

    /// Returns the identity of the party associated with the session.
    pub fn verifier(&self) -> &SP::Verifier {
        &self.verifier
    }

    fn add_scalar(&mut self, store_in: &ScalarTag, value: Value) -> Result<AddSessionUpdate<SP>, RuntimeError> {
        self.storage
            .set_scalar(store_in, value)
            .or_with_context(|| format!("Failed to store the scalar result of `{store_in}`"))?;
        Ok(self.ruleset.update_with_scalar_ready(store_in).into())
    }

    fn add_element(
        &mut self,
        store_in: &MappingTag,
        id: &SP::Verifier,
        value: Value,
    ) -> Result<AddSessionUpdate<SP>, RuntimeError> {
        self.storage
            .set_elem(store_in, id, value)
            .or_with_context(|| format!("Failed to store a mapping element result of `{store_in}`"))?;
        self.ruleset.update_with_element_ready(store_in, id);
        Ok(AddSessionUpdate::StateDidNotChange)
    }

    #[must_use]
    fn register_provable_error(&mut self, evidence: Evidence<SP, P>) -> AddSessionUpdate<SP> {
        let state_change = self.ruleset.update_with_banned_party(evidence.guilty_party());
        self.provable_errors.insert(evidence.guilty_party().clone(), evidence);
        state_change.into()
    }

    #[must_use]
    fn register_attributable_error(&mut self, guilty_party: SP::Verifier, description: String) -> AddSessionUpdate<SP> {
        let state_change = self.ruleset.update_with_banned_party(&guilty_party);
        self.attributable_errors.insert(guilty_party, description);
        state_change.into()
    }

    fn try_add_verified_value(
        &mut self,
        store_in: &MappingTag,
        id: &SP::Verifier,
        value: Value,
    ) -> Result<AddSessionUpdate<SP>, RuntimeError> {
        if let Ok(existing_value) = self.storage.get_elem(store_in, id) {
            let typed_existing_value = existing_value
                .downcast_ref::<VerifiedValue<SP>>()
                .or_with_context(|| format!("Failed to downcast a stored signed message `{store_in}`"))?;
            let typed_received_value = value
                .downcast_ref::<VerifiedValue<SP>>()
                .or_with_context(|| format!("Failed to downcast a newly received message `{store_in}`"))?;

            // Both values are signed, contain the same named value, but are different.
            // This is a provable failure.
            // Note that the payload or metadata of either value may still be invalid
            // (it is possible that it has not been checked yet at this point),
            // but it does not matter since we already got our evidence.
            if typed_existing_value.metadata() != typed_received_value.metadata()
                || typed_existing_value.serialized_value() != typed_received_value.serialized_value()
            {
                let evidence = EvidenceKind::ConflictingMessages(ConflictingMessagesEvidence::new(
                    typed_existing_value,
                    typed_received_value,
                ));
                return Ok(self.register_provable_error(Evidence::new(&self.data.id, id, evidence)));
            }

            // The message is a duplicate, we cannot do anything at this point.
            // If the payload/metadata are invalid, the later checks will produce verifiable evidence.
            // For now we can only report both message IDs that delivered these values,
            // and let the user deal with it, if possible.
            let error = MessageAttributableError::DuplicateMessages(DuplicateMessagesError {
                first: typed_existing_value.message_id().clone(),
                second: typed_received_value.message_id().clone(),
            });
            return Ok(AddSessionUpdate::MessageAttributableError(error));
        }

        self.add_element(store_in, id, value)
    }

    #[must_use]
    fn register_banned_party(&mut self, guilty_party: SP::Verifier, reason: String) -> AddSessionUpdate<SP> {
        let state_change = self.ruleset.update_with_banned_party(&guilty_party);
        self.external_bans.insert(guilty_party, reason);
        state_change.into()
    }

    fn make_report(self, outcome: SessionOutcome<SP, P>) -> SessionReport<SP, P> {
        SessionReport::<SP, P> {
            outcome,
            provable_errors: self.provable_errors,
            attributable_errors: self.attributable_errors,
            external_bans: self.external_bans,
        }
    }

    fn get_output<T: Erasable + Clone>(&self) -> Result<T, RuntimeError> {
        let AnyTag::Scalar(tag) = self.ruleset.output_tag() else {
            return Err(RuntimeError::new("The output node is not a scalar"));
        };
        let value = self
            .storage
            .get_scalar(tag)
            .or_with_context(|| "Failed to get the output value from storage".into())?;
        value
            .downcast::<T>()
            .or_with_context(|| "Failed to downcast the output value".into())
    }

    fn finalize_with_success(self) -> Result<SessionReport<SP, P>, RuntimeError> {
        let result = self.get_output::<P::Output>()?;
        Ok(self.make_report(SessionOutcome::Success(result)))
    }

    /// Terminates the session and returns the report containing the recorded failures of remote parties (if any).
    pub fn terminate(self) -> SessionReport<SP, P> {
        self.make_report(SessionOutcome::ManuallyTerminated)
    }

    /// Registers a received message.
    #[must_use]
    fn add_message(&mut self, message_id: &MessageId<SP>, message: Message<SP>) -> AddSessionUpdate<SP> {
        let tasks = message
            .into_values()
            .into_iter()
            .map(|signed_value| PreprocessMessageTask::new(&self.data, message_id.clone(), signed_value))
            .collect::<Vec<_>>();
        self.preprocessing_tasks.extend(tasks);
        AddSessionUpdate::StateDidNotChange
    }

    /// Attempts to make a task to execute.
    ///
    /// The returned task may be offloaded to a thread pool.
    pub fn make_task(&mut self) -> Result<Option<Task<SP>>, RuntimeError> {
        if let Some(task) = self.preprocessing_tasks.pop() {
            return Ok(Some(task.into()));
        }

        let Some(action) = self.ruleset.pop_action() else {
            return Ok(None);
        };

        let context = TaskContext {
            session_id: &self.data.id,
            storage: &self.storage,
            signing: Some((&self.signer, &self.rng_source)),
        };
        Task::from_action(&context, action).map(Some)
    }

    /// Registers the result of an executed task.
    pub fn with_update(mut self, result: SessionUpdate<SP>) -> Result<SessionState<SP, P>, RuntimeError> {
        let new_state = self.with_update_inner(result)?;
        Ok(match new_state {
            AddSessionUpdate::ReachedOutput => SessionState::ReachedOutput(ReachedOutputSession(self)),
            AddSessionUpdate::ImpossibleToCollect(tags) => {
                let report = self.make_report(SessionOutcome::Unfinishable(UnfinishableOutcome(tags)));
                SessionState::Unfinishable(report)
            }
            AddSessionUpdate::StateDidNotChange => SessionState::InProgress(self),
            AddSessionUpdate::MessageAttributableError(error) => {
                SessionState::InProgressWithMessageError { session: self, error }
            }
            AddSessionUpdate::SpuriousError { store_in, error } => {
                let report = self.make_report(SessionOutcome::SpuriousError(SpuriousErrorOutcome { store_in, error }));
                SessionState::Unfinishable(report)
            }
            AddSessionUpdate::UnattributableFailure { store_in, description } => {
                let report = self.make_report(SessionOutcome::UnattributableFailure(UnattributableFailureOutcome {
                    store_in,
                    description,
                }));
                SessionState::Unfinishable(report)
            }
        })
    }

    /// Registers the result of an executed task.
    fn with_update_inner(&mut self, result: SessionUpdate<SP>) -> Result<AddSessionUpdate<SP>, RuntimeError> {
        match result.into_inner() {
            SessionUpdateEnum::NoActionNeeded => Ok(AddSessionUpdate::StateDidNotChange),
            SessionUpdateEnum::SentBC { store_in } => self.add_scalar(&ScalarTag::from(store_in), Value::new(())),
            SessionUpdateEnum::SentDM { store_in, destination } => {
                self.add_element(&MappingTag::from(store_in), &destination, Value::new(()))
            }
            SessionUpdateEnum::Received { id, message } => Ok(self.add_message(&id, message)),
            SessionUpdateEnum::RuntimeError(error) => Err(error.with_context("Task returned a runtime error")),
            SessionUpdateEnum::SpuriousError { store_in, error } => {
                Ok(AddSessionUpdate::SpuriousError { store_in, error })
            }
            SessionUpdateEnum::UnattributableFailure { store_in, description } => {
                Ok(AddSessionUpdate::UnattributableFailure { store_in, description })
            }
            SessionUpdateEnum::ComputedScalar { store_in, result } => self.add_scalar(&store_in, result),
            SessionUpdateEnum::ComputedMappingElement {
                store_in,
                index,
                result,
            } => self.add_element(&store_in, &index, result),
            SessionUpdateEnum::SenderError {
                store_in,
                guilty_party,
                error,
                on_error,
            } => match on_error {
                OnError::Escalate => Ok(self.register_attributable_error(
                    guilty_party,
                    format!("Error when calculating `{store_in}`: {error}"),
                )),
                OnError::CollectEvidence(sources) => {
                    let (signed_values, forwarded) = collect_evidence(&self.storage, &guilty_party, &sources)
                        .or_with_context(|| format!("Failed to collect evidence for {store_in} failure"))?;
                    let evidence = SenderErrorEvidence::new(&self.verifier, &store_in, signed_values, forwarded, error);
                    Ok(self.register_provable_error(Evidence::new(&self.data.id, &guilty_party, evidence.into())))
                }
            },
            SessionUpdateEnum::AttributableError {
                store_in,
                guilty_party,
                description,
            } => Ok(self.register_attributable_error(
                guilty_party,
                format!("Error when calculating `{store_in}`: {description}"),
            )),
            SessionUpdateEnum::Preprocessed {
                store_in,
                source,
                value,
            } => self.try_add_verified_value(&store_in, &source, value),
            SessionUpdateEnum::MessageError {
                message_id,
                description,
            } => {
                let error = MessageAttributableError::InvalidMessage(InvalidMessageError {
                    message_id,
                    description,
                });
                Ok(AddSessionUpdate::MessageAttributableError(error))
            }
            SessionUpdateEnum::ExternalBan { party_id, reason } => Ok(self.register_banned_party(party_id, reason)),
        }
    }
}

/// The guilty party's signed messages, and its values forwarded by other parties.
type CollectedEvidence<SP> = (Vec<SignedValue<SP>>, Vec<ForwardedEvidence<SP>>);

/// Collects the parts of the evidence of a failure of a computation for `guilty_party`:
/// the signed messages it sent, and the values it sent that were forwarded to us by other parties.
pub(crate) fn collect_evidence<SP: SessionParameters>(
    storage: &Storage<SP::Verifier>,
    guilty_party: &SP::Verifier,
    sources: &BTreeSet<EvidenceSource>,
) -> Result<CollectedEvidence<SP>, RuntimeError> {
    let mut signed_values = Vec::new();
    let mut forwarded = Vec::new();
    for source in sources {
        match source {
            EvidenceSource::Message(name) => {
                let value = storage
                    .get_elem(
                        &MappingTag::from(RemoteSignedTag::new_with_full_name(name)),
                        guilty_party,
                    )
                    .or_with_context(|| format!("Failed to get the signed message `{name}`"))?;
                let signed_value = value
                    .downcast_ref::<VerifiedValue<SP>>()
                    .or_with_context(|| format!("Failed to downcast the signed message `{name}`"))?
                    .clone()
                    .unverify();
                signed_values.push(signed_value);
            }
            EvidenceSource::Forwarded(tag) => {
                let value = storage
                    .get_elem(&MappingTag::from(tag.clone()), guilty_party)
                    .or_with_context(|| format!("Failed to get the forwarded values `{tag}`"))?;
                let values = value
                    .downcast_ref::<ForwardedBundle<SP>>()
                    .or_with_context(|| format!("Failed to downcast the forwarded values `{tag}`"))?
                    .clone();
                forwarded.push(ForwardedEvidence {
                    tag: tag.clone(),
                    values,
                });
            }
        }
    }
    Ok((signed_values, forwarded))
}

/// A wrapper for a session that has reached the output.
#[derive_where::derive_where(Debug)]
pub struct ReachedOutputSession<SP: SessionParameters, P: Protocol<SP>>(Session<SP, P>);

impl<SP, P> ReachedOutputSession<SP, P>
where
    SP: SessionParameters,
    P: Protocol<SP>,
{
    /// Destroys the session and returns the report containing the output
    /// and recorded failures of remote parties (if any).
    pub fn finalize(self) -> Result<SessionReport<SP, P>, RuntimeError> {
        self.0.finalize_with_success()
    }

    /// Returns the contained session allowing to continue with the event loop.
    ///
    /// Can be used to accumulate more shares for protocols with threshold conditions.
    pub fn continue_execution(self) -> Session<SP, P> {
        self.0
    }
}

impl<SP, P> AsRef<Session<SP, P>> for ReachedOutputSession<SP, P>
where
    SP: SessionParameters,
    P: Protocol<SP>,
{
    fn as_ref(&self) -> &Session<SP, P> {
        &self.0
    }
}

/// Possible results of attempting to finalize a session.
#[derive_where::derive_where(Debug)]
pub enum SessionState<SP: SessionParameters, P: Protocol<SP>> {
    /// The session is in progress.
    ///
    /// Continue working with the returned session object.
    InProgress(Session<SP, P>),
    /// The session is in progress, but a message-attributable error was registered.
    ///
    /// Continue working with the returned session object,
    /// and handle the error according to what your transport level allows.
    InProgressWithMessageError {
        /// The session in progress.
        session: Session<SP, P>,
        /// The message-attributable error.
        error: MessageAttributableError<SP>,
    },
    /// The session has reached the output.
    ReachedOutput(ReachedOutputSession<SP, P>),
    /// The session cannot be finished (see the report's outcome for the reason).
    Unfinishable(SessionReport<SP, P>),
}

/// An error that is attributable to a specific message, but not to a specific party.
#[derive_where::derive_where(Debug)]
#[derive(displaydoc::Display)]
pub enum MessageAttributableError<SP: SessionParameters> {
    /// A registered message was found to be invalid.
    #[displaydoc("{0}")]
    InvalidMessage(InvalidMessageError<SP>),
    /// A registered message was found to be a duplicate of a previously registered message.
    #[displaydoc("{0}")]
    DuplicateMessages(DuplicateMessagesError<SP>),
}

impl<SP: SessionParameters> core::error::Error for MessageAttributableError<SP> {}

/// A registered message was found to be invalid.
#[derive_where::derive_where(Debug)]
#[derive(displaydoc::Display)]
#[displaydoc("Invalid message with ID {message_id:?}: {description}")]
pub struct InvalidMessageError<SP: SessionParameters> {
    /// The message's ID.
    ///
    /// The user may possess the means of attributing it to a specific party,
    /// in which case it should be penalized.
    pub message_id: MessageId<SP>,
    /// The description of the error.
    pub description: String,
}

impl<SP: SessionParameters> core::error::Error for InvalidMessageError<SP> {}

/// A registered message was found to be a duplicate of a previously registered message.
#[derive_where::derive_where(Debug)]
#[derive(displaydoc::Display)]
#[displaydoc("Duplicate data in messages with IDs {first:?} and {second:?}")]
pub struct DuplicateMessagesError<SP: SessionParameters> {
    /// The first message's ID.
    ///
    /// The user may possess the means of attributing it to a specific party,
    /// in which case it should be penalized.
    pub first: MessageId<SP>,
    /// The second message's ID.
    ///
    /// The user may possess the means of attributing it to a specific party,
    /// in which case it should be penalized.
    pub second: MessageId<SP>,
}

impl<SP: SessionParameters> core::error::Error for DuplicateMessagesError<SP> {}

/// The results of a session.
#[derive_where::derive_where(Debug, Clone)]
pub struct SessionReport<SP: SessionParameters, P: Protocol<SP>> {
    /// The session's outcome.
    pub outcome: SessionOutcome<SP, P>,
    /// The provable attributable errors registered during the execution.
    pub provable_errors: BTreeMap<SP::Verifier, Evidence<SP, P>>,
    /// The unprovable attributable errors registered during the execution.
    pub attributable_errors: BTreeMap<SP::Verifier, String>,
    /// The bans requested by the user explicitly.
    pub external_bans: BTreeMap<SP::Verifier, String>,
}

impl<SP: SessionParameters, P: Protocol<SP>> SessionReport<SP, P> {
    /// Returns the protocol's output if the session was successful.
    pub fn success(self) -> Option<P::Output> {
        if let SessionOutcome::Success(output) = self.outcome {
            Some(output)
        } else {
            None
        }
    }

    /// Returns a reference to the protocol's output if the session was successful.
    pub fn success_ref(&self) -> Option<&P::Output> {
        if let SessionOutcome::Success(output) = &self.outcome {
            Some(output)
        } else {
            None
        }
    }
}

/// Possible session outcomes.
#[derive_where::derive_where(Debug, Clone)]
#[derive(displaydoc::Display)]
pub enum SessionOutcome<SP: SessionParameters, P: Protocol<SP>> {
    /// Reached the output successfully.
    #[displaydoc("Success: {0:?}")]
    Success(P::Output),
    /// Was terminated via [`Session::terminate`].
    #[displaydoc("Manually terminated")]
    ManuallyTerminated,
    /// Some collect nodes are impossible to finish due to some parties having been banned.
    #[displaydoc("Unfinishable: {0}")]
    Unfinishable(UnfinishableOutcome),
    /// A [`SpuriousError`] error occurred in one of the computations.
    #[displaydoc("Spurious error: {0}")]
    SpuriousError(SpuriousErrorOutcome),
    /// An unattributable failure occurred in one of the computations.
    #[displaydoc("Unattributable failure: {0}")]
    UnattributableFailure(UnattributableFailureOutcome),
}

enum AddSessionUpdate<SP: SessionParameters> {
    StateDidNotChange,
    ReachedOutput,
    ImpossibleToCollect(Vec<ScalarTag>),
    MessageAttributableError(MessageAttributableError<SP>),
    SpuriousError { store_in: AnyTag, error: SpuriousError },
    UnattributableFailure { store_in: AnyTag, description: String },
}

impl<SP: SessionParameters> From<RulesetStateChange> for AddSessionUpdate<SP> {
    fn from(source: RulesetStateChange) -> Self {
        match source {
            RulesetStateChange::NotChanged => Self::StateDidNotChange,
            RulesetStateChange::ReachedOutput => Self::ReachedOutput,
            RulesetStateChange::ImpossibleToCollect(tags) => Self::ImpossibleToCollect(tags),
        }
    }
}

/// Contains the specifics about why the session was impossible to finalize.
#[derive(Debug, Clone)]
pub struct UnfinishableOutcome(Vec<ScalarTag>);

impl Display for UnfinishableOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Impossible to collect: {}", self.0.iter().join(", "))
    }
}

/// Contains the specifics about a spurious error that made the session impossible to finalize.
#[derive(Debug, Clone)]
pub struct SpuriousErrorOutcome {
    store_in: AnyTag,
    error: SpuriousError,
}

impl Display for SpuriousErrorOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Spurious error when calculating {}: {}", self.store_in, self.error)
    }
}

/// Contains the specifics about an unattributable failure that made the session impossible to finalize.
#[derive(Debug, Clone)]
pub struct UnattributableFailureOutcome {
    store_in: AnyTag,
    description: String,
}

impl Display for UnattributableFailureOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Failure when calculating {}: {}", self.store_in, self.description)
    }
}
