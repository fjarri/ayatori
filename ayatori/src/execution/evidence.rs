use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::marker::PhantomData;

use super::{
    session::build_graph,
    storage::Storage,
    task::{ForwardedBundle, SessionUpdateEnum, Task, TaskContext, check_forwarded_value},
};
use crate::{
    entities::{
        AnyTag, EvidenceVerdict, MappingTag, MessageId, RemoteSignedTag, RuntimeError, SenderError, SessionId,
        SignedValue, TransposedForwardTag, Value, VerificationError, VerifiedValue,
    },
    flat_representation::{Ruleset, find_node},
    traced_error::{Traceable, TraceableResult},
    traits::{Protocol, SessionParameters},
};

/// Evidence of malicious behavior of a protocol participant,
/// verifiable by anyone having access to the shared public data used during the protocol's execution.
#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence<SP: SessionParameters, P: Protocol<SP>> {
    session_id: SessionId<SP>,
    guilty_party: SP::Verifier,
    kind: EvidenceKind<SP, P>,
}

impl<SP: SessionParameters, P: Protocol<SP>> Evidence<SP, P> {
    pub(crate) fn new(session_id: &SessionId<SP>, guilty_party: &SP::Verifier, kind: EvidenceKind<SP, P>) -> Self {
        Self {
            session_id: session_id.clone(),
            guilty_party: guilty_party.clone(),
            kind,
        }
    }

    /// Returns the ID of the session where the evidence was recorded.
    pub fn session_id(&self) -> &SessionId<SP> {
        &self.session_id
    }

    /// Returns the ID of the guilty party.
    pub fn guilty_party(&self) -> &SP::Verifier {
        &self.guilty_party
    }

    /// Verifies the evidence given the same public shared data used for the protocol execution.
    pub fn verify(&self, shared_data: &P::SharedData) -> Result<EvidenceVerdict, RuntimeError> {
        self.kind.verify(&self.session_id, &self.guilty_party, shared_data)
    }

    /// Returns the description of the encountered error.
    pub fn description(&self) -> String {
        format!(
            "Evidence for Session ID {:?} and party {:?}: {}",
            self.session_id,
            self.guilty_party,
            self.kind.description()
        )
    }
}

#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum EvidenceKind<SP: SessionParameters, P: Protocol<SP>> {
    SenderError(SenderErrorEvidence<SP, P>),
    ConflictingMessages(ConflictingMessagesEvidence<SP>),
}

impl<SP: SessionParameters, P: Protocol<SP>> EvidenceKind<SP, P> {
    pub fn verify(
        &self,
        session_id: &SessionId<SP>,
        guilty_party: &SP::Verifier,
        shared_data: &P::SharedData,
    ) -> Result<EvidenceVerdict, RuntimeError> {
        match self {
            Self::SenderError(evidence) => evidence.verify(session_id, guilty_party, shared_data),
            Self::ConflictingMessages(evidence) => evidence.verify(session_id, guilty_party),
        }
    }

    pub fn description(&self) -> String {
        match self {
            Self::SenderError(evidence) => evidence.description(),
            Self::ConflictingMessages(evidence) => evidence.description(),
        }
    }
}

#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ConflictingMessagesEvidence<SP: SessionParameters> {
    first: SignedValue<SP>,
    second: SignedValue<SP>,
}

impl<SP: SessionParameters> ConflictingMessagesEvidence<SP> {
    pub(crate) fn new(first: &VerifiedValue<SP>, second: &VerifiedValue<SP>) -> Self {
        Self {
            first: first.clone().unverify(),
            second: second.clone().unverify(),
        }
    }

    pub fn description(&self) -> String {
        format!("conflicting messages for value {}", self.first.metadata().full_name())
    }

    pub fn verify(
        &self,
        session_id: &SessionId<SP>,
        guilty_party: &SP::Verifier,
    ) -> Result<EvidenceVerdict, RuntimeError> {
        if guilty_party != self.first.source() {
            return Ok(EvidenceVerdict::invalid(
                "First message's source does not match `guilty_party`",
            ));
        }

        if guilty_party != self.second.source() {
            return Ok(EvidenceVerdict::invalid(
                "Second message's source does not match `guilty_party`",
            ));
        }

        if self.first.metadata() != self.second.metadata() {
            return Ok(EvidenceVerdict::invalid("Message metadatas differ"));
        }

        if self.first.metadata().session_id() != session_id {
            return Ok(EvidenceVerdict::invalid(
                "Message's session ID does not match the one stored",
            ));
        }

        let first_value = match self.first.clone().verify_and_unpack() {
            Ok(value) => value,
            Err(VerificationError::SignatureMismatch) => {
                return Ok(EvidenceVerdict::invalid(
                    "Signature mismatch when verifying the first value",
                ));
            }
            Err(VerificationError::Runtime(error)) => {
                return Err(error.with_context("Failed to verify the first value"));
            }
        };
        let second_value = match self.second.clone().verify_and_unpack() {
            Ok(value) => value,
            Err(VerificationError::SignatureMismatch) => {
                return Ok(EvidenceVerdict::invalid(
                    "Signature mismatch when verifying the second value",
                ));
            }
            Err(VerificationError::Runtime(error)) => {
                return Err(error.with_context("Failed to verify the second value"));
            }
        };

        if first_value == second_value {
            return Ok(EvidenceVerdict::invalid("Serialized values of both messages are equal"));
        }

        Ok(EvidenceVerdict::valid())
    }
}

/// The values the guilty party sent to other parties, which were forwarded to the party reporting the failure.
#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ForwardedEvidence<SP: SessionParameters> {
    /// The slot holding the forwarded values in the verification graph.
    pub(crate) tag: TransposedForwardTag,
    /// The values signed by the guilty party, keyed by the forwarder (the party they were addressed to).
    pub(crate) values: ForwardedBundle<SP>,
}

/// A failure of a provable `mf-a` function or of a deserialization, blamed on the party whose entry was computed.
///
/// Verified by re-running the failed computation from the guilty party's signed messages
/// (and the public inputs), in the graph built for the party that reported the failure.
#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SenderErrorEvidence<SP: SessionParameters, P: Protocol<SP>> {
    reported_by: SP::Verifier,
    failed_at: MappingTag,
    signed_values: Vec<SignedValue<SP>>,
    forwarded: Vec<ForwardedEvidence<SP>>,
    error: SenderError,
    phantom: PhantomData<fn() -> P>,
}

impl<SP: SessionParameters, P: Protocol<SP>> SenderErrorEvidence<SP, P> {
    pub fn new(
        reported_by: &SP::Verifier,
        failed_at: &MappingTag,
        signed_values: Vec<SignedValue<SP>>,
        forwarded: Vec<ForwardedEvidence<SP>>,
        error: SenderError,
    ) -> Self {
        Self {
            reported_by: reported_by.clone(),
            failed_at: failed_at.clone(),
            signed_values,
            forwarded,
            error,
            phantom: PhantomData,
        }
    }

    pub fn description(&self) -> String {
        self.error.to_string()
    }

    pub fn verify(
        &self,
        session_id: &SessionId<SP>,
        guilty_party: &SP::Verifier,
        shared_data: &P::SharedData,
    ) -> Result<EvidenceVerdict, RuntimeError> {
        let root = build_graph::<SP, P>(&self.reported_by, shared_data)
            .or_with_context(|| "Failed to build the protocol graph".into())?;
        let Ok(target) = find_node(&root, &AnyTag::Mapping(self.failed_at.clone())) else {
            return Ok(EvidenceVerdict::invalid(format!(
                "Node `{}` was not found in the graph",
                self.failed_at
            )));
        };
        let ruleset = match Ruleset::new_for_verification(&target, guilty_party) {
            Ok(ruleset) => ruleset,
            Err(error) => {
                return Ok(EvidenceVerdict::invalid(format!(
                    "Failed to build the rules for `{}`: {error}",
                    self.failed_at
                )));
            }
        };

        let verifier = EvidenceVerifier {
            session_id,
            reported_by: &self.reported_by,
            guilty_party,
            failed_at: &self.failed_at,
            ruleset,
            storage: Storage::new(),
        };
        verifier.run(&self.signed_values, &self.forwarded)
    }
}

impl<SP: SessionParameters, P: Protocol<SP>> From<SenderErrorEvidence<SP, P>> for EvidenceKind<SP, P> {
    fn from(source: SenderErrorEvidence<SP, P>) -> Self {
        Self::SenderError(source)
    }
}

/// Re-runs the computation of the entry `guilty_party` of the node `failed_at`, expecting it to fail.
struct EvidenceVerifier<'a, SP: SessionParameters> {
    session_id: &'a SessionId<SP>,
    reported_by: &'a SP::Verifier,
    guilty_party: &'a SP::Verifier,
    failed_at: &'a MappingTag,
    ruleset: Ruleset<SP>,
    storage: Storage<SP::Verifier>,
}

impl<SP: SessionParameters> EvidenceVerifier<'_, SP> {
    fn add_scalar(&mut self, tag: &crate::entities::ScalarTag, value: Value) -> Result<(), RuntimeError> {
        self.storage.set_scalar(tag, value)?;
        // In verification mode the root is a mapping, and there are no collect rules
        // that could become unsatisfiable, so the state change can be ignored.
        let _state_change = self.ruleset.update_with_scalar_ready(tag);
        Ok(())
    }

    fn add_element(&mut self, tag: &MappingTag, id: &SP::Verifier, value: Value) -> Result<(), RuntimeError> {
        self.storage.set_elem(tag, id, value)?;
        self.ruleset.update_with_element_ready(tag, id);
        Ok(())
    }

    /// Checks the evidence messages and adds them to the storage.
    fn add_messages(&mut self, signed_values: &[SignedValue<SP>]) -> Result<Option<EvidenceVerdict>, RuntimeError> {
        let mut names = BTreeSet::new();
        for signed_value in signed_values {
            if signed_value.source() != self.guilty_party {
                return Ok(Some(EvidenceVerdict::invalid(
                    "The message source is not that of the guilty party",
                )));
            }

            let metadata = signed_value.metadata();
            if let Some(destination) = metadata.destination()
                && destination != self.reported_by
            {
                return Ok(Some(EvidenceVerdict::invalid(
                    "The destination of stored messages differs from the ID of the party that reported the failure",
                )));
            }

            if metadata.session_id() != self.session_id {
                return Ok(Some(EvidenceVerdict::invalid(
                    "Message's session ID does not match the one stored",
                )));
            }

            if !names.insert(metadata.full_name().clone()) {
                return Ok(Some(EvidenceVerdict::invalid(format!(
                    "Several messages with the label `{}`",
                    metadata.full_name()
                ))));
            }

            let verified_value = match signed_value.clone().verify(&MessageId::from_usize(0)) {
                Ok(value) => value,
                Err(VerificationError::SignatureMismatch) => {
                    return Ok(Some(EvidenceVerdict::invalid(
                        "Signature mismatch in an evidence message",
                    )));
                }
                Err(VerificationError::Runtime(error)) => {
                    return Err(error.with_context("Failed to verify an evidence message"));
                }
            };

            let store_in = RemoteSignedTag::new_with_full_name(verified_value.metadata().full_name());
            self.add_element(&store_in.into(), self.guilty_party, Value::new(verified_value))?;
        }
        Ok(None)
    }

    /// Checks the forwarded values sent by the guilty party and adds them to the storage.
    fn add_forwarded(&mut self, forwarded: &[ForwardedEvidence<SP>]) -> Result<Option<EvidenceVerdict>, RuntimeError> {
        let mut tags = BTreeSet::new();
        for item in forwarded {
            if !tags.insert(item.tag.clone()) {
                return Ok(Some(EvidenceVerdict::invalid(format!(
                    "Several sets of forwarded values for `{}`",
                    item.tag
                ))));
            }
            let Some(leaf) = self.ruleset.forwarded_leaves().get(&item.tag) else {
                return Ok(Some(EvidenceVerdict::invalid(format!(
                    "Forwarded values `{}` are not used in the computation",
                    item.tag
                ))));
            };
            let forwarders = item.values.keys().cloned().collect::<BTreeSet<_>>();
            if !forwarders.is_subset(leaf.forwarders.ids()) || !leaf.forwarders.has_quorum(&forwarders) {
                return Ok(Some(EvidenceVerdict::invalid(format!(
                    "Forwarded values `{}` do not come from a quorum of forwarders",
                    item.tag
                ))));
            }
            for (forwarder, value) in &item.values {
                if let Err(error) = check_forwarded_value(
                    value,
                    self.guilty_party,
                    forwarder,
                    &leaf.original_label,
                    self.session_id,
                ) {
                    return Ok(Some(EvidenceVerdict::invalid(format!(
                        "Invalid forwarded value in `{}`: {error}",
                        item.tag
                    ))));
                }
            }
            self.add_element(
                &item.tag.clone().into(),
                self.guilty_party,
                Value::new(item.values.clone()),
            )?;
        }
        Ok(None)
    }

    fn run(
        mut self,
        signed_values: &[SignedValue<SP>],
        forwarded: &[ForwardedEvidence<SP>],
    ) -> Result<EvidenceVerdict, RuntimeError> {
        if !self.ruleset.secret_inputs().is_empty() || self.ruleset.rng_slot().is_some() {
            // Cannot happen for a correctly typed graph: provable nodes cannot depend on secret data.
            return Ok(EvidenceVerdict::invalid(format!(
                "Node `{}` depends on secret data",
                self.failed_at
            )));
        }

        for (tag, value) in self.ruleset.public_values().to_vec() {
            self.add_scalar(&tag, value)?;
        }

        if let Some(verdict) = self.add_messages(signed_values)? {
            return Ok(verdict);
        }

        if let Some(verdict) = self.add_forwarded(forwarded)? {
            return Ok(verdict);
        }

        while let Some(action) = self.ruleset.pop_action() {
            let context = TaskContext {
                session_id: self.session_id,
                storage: &self.storage,
                signing: None,
            };
            let task = Task::from_action(&context, action).or_with_context(|| "Failed to create a task".into())?;
            let update = match task {
                Task::Deterministic(task) => task.execute().into_inner(),
                Task::Send(_task) => {
                    // Outgoing message nodes can only be dependencies (not arguments),
                    // so they cannot be in the verification graph.
                    return Err(RuntimeError::new(
                        "Unexpected outgoing message node encountered when reproducing the failure",
                    ));
                }
            };

            match update {
                SessionUpdateEnum::NoActionNeeded => {}
                SessionUpdateEnum::ComputedScalar { store_in, result } => self.add_scalar(&store_in, result)?,
                SessionUpdateEnum::ComputedMappingElement {
                    store_in,
                    index,
                    result,
                } => {
                    if &store_in == self.failed_at && &index == self.guilty_party {
                        return Ok(EvidenceVerdict::invalid(format!(
                            "The computation of `{store_in}` succeeded"
                        )));
                    }
                    self.add_element(&store_in, &index, result)?;
                }
                SessionUpdateEnum::SenderError {
                    store_in,
                    guilty_party,
                    error,
                    ..
                } => {
                    return Ok(if &store_in == self.failed_at && &guilty_party == self.guilty_party {
                        EvidenceVerdict::valid()
                    } else {
                        EvidenceVerdict::invalid(format!(
                            "Unexpected failure of `{store_in}` for {guilty_party:?}: {error}"
                        ))
                    });
                }
                SessionUpdateEnum::RuntimeError(error) => {
                    return Err(error.with_context("A task returned a runtime error"));
                }
                other => {
                    return Ok(EvidenceVerdict::invalid(format!(
                        "Unexpected result when reproducing the failure: {other:?}"
                    )));
                }
            }
        }

        Ok(EvidenceVerdict::invalid(format!(
            "All tasks were executed, but `{}` was not computed",
            self.failed_at
        )))
    }
}
