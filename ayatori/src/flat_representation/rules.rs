use alloc::{boxed::Box, collections::BTreeSet, string::ToString, vec::Vec};
use core::fmt::{self, Display};

use itertools::Itertools;

use super::{
    actions::{
        Action, CollectAction, ComputeDeserializeElementAction, ComputeMappingElementAction, ComputeScalarAction,
        ComputeSerializeAndSignElementAction, ComputeSerializeAndSignScalarAction, ForkOutputAction,
        MergeScalarsAction, SendBCAction, SendDMAction,
    },
    conditions::{
        ElementCondition, ElementConditionWithState, QuorumCondition, QuorumConditionWithState, ScalarCondition,
        ScalarConditionWithState,
    },
};
use crate::{
    entities::{
        AnyTag, ComputedMappingTag, ComputedScalarTag, FullName, LocalSignedBCTag, LocalSignedDMTag, MappingTag,
        MergedScalarTag, PartyGroup, ReceivedTag, RemoteSignedTag, ScalarTag, SentBCTag, SentDMTag, SerdeAdapter,
    },
    traits::SessionParameters,
    typed_graph::{MakeCollected, MakeMerged, MappingFunction, ScalarFunction, Side},
};

/// What to do when an `mf-a` function (including `deserialize-and-check`) fails for some entry.
#[derive(Debug, Clone)]
pub(crate) enum OnError {
    /// The failure is provable: collect the guilty party's messages with these labels as the evidence.
    CollectEvidence(BTreeSet<FullName>),
    /// The failure is attributable, but there is no evidence to collect.
    Escalate,
}

#[derive_where::derive_where(Debug)]
pub(super) struct ScalarRule<SP: SessionParameters> {
    dependencies_condition: ScalarConditionWithState,
    scalar_condition: ScalarConditionWithState,
    kind: ScalarRuleKind<SP>,
}

#[derive_where::derive_where(Debug)]
pub(super) enum ScalarRuleKind<SP: SessionParameters> {
    Compute {
        store_in: ComputedScalarTag,
        function: ScalarFunction<SP>,
        args: Vec<ScalarTag>,
    },
    ForkOutput {
        store_in: ComputedScalarTag,
        fork: ComputedScalarTag,
        side: Side,
    },
    SerializeAndSign {
        store_in: LocalSignedBCTag,
        data: ScalarTag,
        message_name: FullName,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
    },
    Merge {
        store_in: MergedScalarTag,
        left: ScalarTag,
        right: ScalarTag,
        make: MakeMerged,
    },
}

impl<SP: SessionParameters> ScalarRule<SP> {
    /// If this rule computes `tag`, replaces its function with `map(function)` and returns `true`.
    #[cfg(feature = "dev")]
    pub fn replace_function(
        &mut self,
        tag: &ComputedScalarTag,
        map: &mut dyn FnMut(ScalarFunction<SP>) -> ScalarFunction<SP>,
    ) -> bool {
        match &mut self.kind {
            ScalarRuleKind::Compute { store_in, function, .. } if store_in == tag => {
                *function = map(function.clone());
                true
            }
            _ => false,
        }
    }

    pub fn new_compute(
        store_in: ComputedScalarTag,
        function: ScalarFunction<SP>,
        args: Vec<ScalarTag>,
        dependencies: Vec<ScalarTag>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::all_of(args.iter().cloned())),
            kind: ScalarRuleKind::Compute {
                store_in,
                function,
                args,
            },
        }
    }

    pub fn new_fork_output(
        store_in: ComputedScalarTag,
        fork: ComputedScalarTag,
        side: Side,
        dependencies: Vec<ScalarTag>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::all_of([fork.clone().into()])),
            kind: ScalarRuleKind::ForkOutput { store_in, fork, side },
        }
    }

    pub fn new_serialize_and_sign(
        store_in: LocalSignedBCTag,
        data: ScalarTag,
        message_name: FullName,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::empty()),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::all_of([data.clone()])),
            kind: ScalarRuleKind::SerializeAndSign {
                store_in,
                data,
                message_name,
                serde_adapter,
            },
        }
    }

    pub fn new_merge(
        store_in: MergedScalarTag,
        left: ScalarTag,
        right: ScalarTag,
        make: MakeMerged,
        dependencies: Vec<ScalarTag>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::either(left.clone(), right.clone())),
            kind: ScalarRuleKind::Merge {
                store_in,
                left,
                right,
                make,
            },
        }
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        self.scalar_condition.update_with_scalar_ready(tag);
        self.dependencies_condition.update_with_scalar_ready(tag);
    }

    pub fn is_satisfied(&self) -> bool {
        self.dependencies_condition.is_satisfied() && self.scalar_condition.is_satisfied()
    }

    pub fn into_action(self) -> Action<SP> {
        match self.kind {
            ScalarRuleKind::Compute {
                store_in,
                function,
                args,
            } => Action::ComputeScalar(ComputeScalarAction {
                store_in,
                function,
                args,
            }),
            ScalarRuleKind::ForkOutput { store_in, fork, side } => {
                Action::ForkOutput(ForkOutputAction { store_in, fork, side })
            }
            ScalarRuleKind::SerializeAndSign {
                store_in,
                data,
                message_name,
                serde_adapter,
            } => Action::ComputeSerializeAndSignScalar(ComputeSerializeAndSignScalarAction {
                store_in,
                data,
                message_name,
                serde_adapter,
            }),
            ScalarRuleKind::Merge {
                store_in,
                left,
                right,
                make,
            } => Action::MergeScalar(MergeScalarsAction {
                store_in,
                left,
                right,
                make,
            }),
        }
    }
}

#[derive_where::derive_where(Debug)]
pub(super) struct CollectRule<SP: SessionParameters> {
    dependencies_condition: ScalarConditionWithState,
    quorum_condition: QuorumConditionWithState<SP::Verifier>,
    store_in: ScalarTag,
    values: MappingTag,
    make: MakeCollected<SP>,
}

impl<SP: SessionParameters> CollectRule<SP> {
    /// A `collect` node, or the `sent-all` node of a direct message (for which `group` requires all the destinations).
    pub fn new(
        store_in: ScalarTag,
        values: MappingTag,
        group: Box<dyn PartyGroup<SP::Verifier>>,
        make: MakeCollected<SP>,
        dependencies: Vec<ScalarTag>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            quorum_condition: QuorumConditionWithState::new(QuorumCondition::new(values.clone(), group)),
            store_in,
            values,
            make,
        }
    }

    pub fn store_in(&self) -> &ScalarTag {
        &self.store_in
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        self.dependencies_condition.update_with_scalar_ready(tag);
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &SP::Verifier) {
        self.quorum_condition.update_with_element_ready(tag, id);
    }

    pub fn update_with_banned_party(&mut self, id: &SP::Verifier) {
        self.quorum_condition.update_with_banned_party(id);
    }

    pub fn is_satisfied(&self) -> bool {
        self.dependencies_condition.is_satisfied() && self.quorum_condition.is_satisfied()
    }

    pub fn is_satisfiable(&self) -> bool {
        self.quorum_condition.is_satisfiable()
    }

    pub fn into_action(self) -> Action<SP> {
        Action::Collect(CollectAction {
            store_in: self.store_in,
            values: self.values,
            sources: self.quorum_condition.available_ids(),
            make: self.make,
        })
    }
}

#[derive_where::derive_where(Debug)]
pub(super) struct MappingRule<SP: SessionParameters> {
    dependencies_condition: ScalarConditionWithState,
    scalar_condition: ScalarConditionWithState,
    element_condition: ElementConditionWithState<SP::Verifier>,
    kind: MappingRuleKind<SP>,
}

#[derive_where::derive_where(Debug)]
pub(super) enum MappingRuleKind<SP: SessionParameters> {
    Compute {
        store_in: ComputedMappingTag,
        function: MappingFunction<SP>,
        args: Vec<AnyTag>,
        on_error: OnError,
    },
    SerializeAndSign {
        store_in: LocalSignedDMTag,
        data: MappingTag,
        message_name: FullName,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
    },
    Deserialize {
        store_in: ReceivedTag,
        data: RemoteSignedTag,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
        expected_senders: BTreeSet<SP::Verifier>,
        is_direct: bool,
        on_error: OnError,
    },
}

fn split_args(args: &[AnyTag]) -> (Vec<ScalarTag>, Vec<MappingTag>) {
    let mut scalars = Vec::new();
    let mut mappings = Vec::new();
    for arg in args {
        match arg {
            AnyTag::Scalar(tag) => scalars.push(tag.clone()),
            AnyTag::Mapping(tag) => mappings.push(tag.clone()),
        }
    }
    (scalars, mappings)
}

impl<SP: SessionParameters> MappingRule<SP> {
    /// If this rule computes `tag`, replaces its function with `map(function)` and returns `true`.
    #[cfg(feature = "dev")]
    pub fn replace_function(
        &mut self,
        tag: &ComputedMappingTag,
        map: &mut dyn FnMut(MappingFunction<SP>) -> MappingFunction<SP>,
    ) -> bool {
        match &mut self.kind {
            MappingRuleKind::Compute { store_in, function, .. } if store_in == tag => {
                *function = map(function.clone());
                true
            }
            _ => false,
        }
    }

    fn new(
        kind: MappingRuleKind<SP>,
        scalars: Vec<ScalarTag>,
        mappings: Vec<MappingTag>,
        dependencies: Vec<ScalarTag>,
        possible_ids: &BTreeSet<SP::Verifier>,
    ) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::all_of(scalars)),
            element_condition: ElementConditionWithState::new(ElementCondition::all_of(mappings), possible_ids),
            kind,
        }
    }

    pub fn new_compute(
        store_in: ComputedMappingTag,
        function: MappingFunction<SP>,
        args: Vec<AnyTag>,
        dependencies: Vec<ScalarTag>,
        possible_ids: &BTreeSet<SP::Verifier>,
        on_error: OnError,
    ) -> Self {
        let (scalars, mappings) = split_args(&args);
        let kind = MappingRuleKind::Compute {
            store_in,
            function,
            args,
            on_error,
        };
        Self::new(kind, scalars, mappings, dependencies, possible_ids)
    }

    pub fn new_serialize_and_sign(
        store_in: LocalSignedDMTag,
        data: MappingTag,
        message_name: FullName,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
        possible_ids: &BTreeSet<SP::Verifier>,
    ) -> Self {
        let mappings = Vec::from([data.clone()]);
        let kind = MappingRuleKind::SerializeAndSign {
            store_in,
            data,
            message_name,
            serde_adapter,
        };
        Self::new(kind, Vec::new(), mappings, Vec::new(), possible_ids)
    }

    pub fn new_deserialize(
        data: RemoteSignedTag,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
        is_direct: bool,
        dependencies: Vec<ScalarTag>,
        possible_ids: &BTreeSet<SP::Verifier>,
        on_error: OnError,
    ) -> Self {
        let mappings = Vec::from([data.clone().into()]);
        let kind = MappingRuleKind::Deserialize {
            store_in: data.to_received(),
            data,
            serde_adapter,
            expected_senders: possible_ids.clone(),
            is_direct,
            on_error,
        };
        Self::new(kind, Vec::new(), mappings, dependencies, possible_ids)
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        self.scalar_condition.update_with_scalar_ready(tag);
        self.dependencies_condition.update_with_scalar_ready(tag);
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &SP::Verifier) {
        self.element_condition.update_with_element_ready(tag, id);
    }

    pub fn pop_satisfied(&mut self) -> Option<SP::Verifier> {
        if !self.dependencies_condition.is_satisfied() || !self.scalar_condition.is_satisfied() {
            return None;
        }

        self.element_condition.pop_satisfied()
    }

    pub fn make_action(&self, id: SP::Verifier) -> Action<SP> {
        match &self.kind {
            MappingRuleKind::Compute {
                store_in,
                function,
                args,
                on_error,
            } => Action::ComputeMappingElement(ComputeMappingElementAction {
                store_in: store_in.clone(),
                index: id,
                function: function.clone(),
                args: args.clone(),
                on_error: on_error.clone(),
            }),
            MappingRuleKind::SerializeAndSign {
                store_in,
                data,
                message_name,
                serde_adapter,
            } => Action::ComputeSerializeAndSignElement(ComputeSerializeAndSignElementAction {
                store_in: store_in.clone(),
                index: id,
                data: data.clone(),
                message_name: message_name.clone(),
                serde_adapter: serde_adapter.clone(),
            }),
            MappingRuleKind::Deserialize {
                store_in,
                data,
                serde_adapter,
                expected_senders,
                is_direct,
                on_error,
            } => Action::ComputeDeserializeElement(ComputeDeserializeElementAction {
                store_in: store_in.clone(),
                index: id,
                data: data.clone(),
                serde_adapter: serde_adapter.clone(),
                expected_senders: expected_senders.clone(),
                is_direct: *is_direct,
                on_error: on_error.clone(),
            }),
        }
    }
}

#[derive_where::derive_where(Debug)]
pub(super) struct SendBCRule<SP: SessionParameters> {
    dependencies_condition: ScalarConditionWithState,
    scalar_condition: ScalarConditionWithState,
    store_in: SentBCTag,
    to_send: LocalSignedBCTag,
    destinations: BTreeSet<SP::Verifier>,
}

impl<SP: SessionParameters> SendBCRule<SP> {
    pub fn new(to_send: LocalSignedBCTag, destinations: BTreeSet<SP::Verifier>, dependencies: Vec<ScalarTag>) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            scalar_condition: ScalarConditionWithState::new(ScalarCondition::all_of([to_send.clone().into()])),
            store_in: to_send.to_broadcast_message_sent(),
            to_send,
            destinations,
        }
    }

    pub fn is_satisfied(&self) -> bool {
        self.dependencies_condition.is_satisfied() && self.scalar_condition.is_satisfied()
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        self.scalar_condition.update_with_scalar_ready(tag);
        self.dependencies_condition.update_with_scalar_ready(tag);
    }

    pub fn into_action(self) -> Action<SP> {
        Action::SendBC(SendBCAction {
            store_in: self.store_in,
            to_send: self.to_send,
            destinations: self.destinations,
        })
    }
}

#[derive_where::derive_where(Debug)]
pub(super) struct SendDMRule<SP: SessionParameters> {
    dependencies_condition: ScalarConditionWithState,
    element_condition: ElementConditionWithState<SP::Verifier>,
    store_in: SentDMTag,
    to_send: LocalSignedDMTag,
}

impl<SP: SessionParameters> SendDMRule<SP> {
    pub fn new(to_send: LocalSignedDMTag, dependencies: Vec<ScalarTag>, possible_ids: &BTreeSet<SP::Verifier>) -> Self {
        Self {
            dependencies_condition: ScalarConditionWithState::new(ScalarCondition::all_of(dependencies)),
            element_condition: ElementConditionWithState::new(
                ElementCondition::all_of([to_send.clone().into()]),
                possible_ids,
            ),
            store_in: to_send.to_direct_message_sent(),
            to_send,
        }
    }

    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) {
        self.dependencies_condition.update_with_scalar_ready(tag);
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &SP::Verifier) {
        self.element_condition.update_with_element_ready(tag, id);
    }

    pub fn pop_satisfied(&mut self) -> Option<SP::Verifier> {
        if !self.dependencies_condition.is_satisfied() {
            return None;
        }

        self.element_condition.pop_satisfied()
    }

    pub fn make_action(&self, id: SP::Verifier) -> Action<SP> {
        Action::SendDM(SendDMAction {
            store_in: self.store_in.clone(),
            to_send: self.to_send.clone(),
            destination: id,
        })
    }
}

impl<SP: SessionParameters> Display for ScalarRule<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        if !self.dependencies_condition.is_satisfied() {
            writeln!(f, "if {}", self.dependencies_condition)?;
        }
        if !self.scalar_condition.is_satisfied() {
            writeln!(f, "if {}", self.scalar_condition)?;
        }
        match &self.kind {
            ScalarRuleKind::Compute {
                store_in,
                function,
                args,
            } => writeln!(
                f,
                "  {store_in} = {function:?}({})",
                args.iter().map(ToString::to_string).join(", ")
            ),
            ScalarRuleKind::ForkOutput { store_in, fork, side } => {
                writeln!(f, "  {store_in} = {fork}.{side:?}")
            }
            ScalarRuleKind::SerializeAndSign { store_in, data, .. } => {
                writeln!(f, "  {store_in} = serialize-and-sign({data})")
            }
            ScalarRuleKind::Merge {
                store_in, left, right, ..
            } => writeln!(f, "  {store_in} = {left} | {right}"),
        }
    }
}

impl<SP: SessionParameters> Display for CollectRule<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        if !self.dependencies_condition.is_satisfied() {
            writeln!(f, "if {}", self.dependencies_condition)?;
        }
        if !self.quorum_condition.is_satisfied() {
            writeln!(f, "if {}", self.quorum_condition)?;
        }
        writeln!(f, "  {} = collect({})", self.store_in, self.values)
    }
}

impl<SP: SessionParameters> Display for MappingRule<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        if !self.dependencies_condition.is_satisfied() {
            writeln!(f, "if {}", self.dependencies_condition)?;
        }
        if !self.scalar_condition.is_satisfied() {
            writeln!(f, "if {}", self.scalar_condition)?;
        }
        writeln!(f, "if {}", self.element_condition)?;
        write!(f, "  {}", self.kind)
    }
}

impl<SP: SessionParameters> Display for MappingRuleKind<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        match self {
            Self::Compute {
                store_in,
                function,
                args,
                ..
            } => writeln!(
                f,
                "{store_in} = {function:?}({})",
                args.iter().map(ToString::to_string).join(", ")
            ),
            Self::SerializeAndSign { store_in, data, .. } => writeln!(f, "{store_in} = serialize-and-sign({data})"),
            Self::Deserialize { store_in, data, .. } => writeln!(f, "{store_in} = deserialize-and-check({data})"),
        }
    }
}

impl<SP: SessionParameters> Display for SendBCRule<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        if !self.dependencies_condition.is_satisfied() {
            writeln!(f, "if {}", self.dependencies_condition)?;
        }
        if !self.scalar_condition.is_satisfied() {
            writeln!(f, "if {}", self.scalar_condition)?;
        }
        writeln!(f, "  {} = broadcast_message({})", self.store_in, self.to_send)
    }
}

impl<SP: SessionParameters> Display for SendDMRule<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        if !self.dependencies_condition.is_satisfied() {
            writeln!(f, "if {}", self.dependencies_condition)?;
        }
        writeln!(f, "if {}", self.element_condition)?;
        writeln!(f, "  {} = direct_message({})", self.store_in, self.to_send)
    }
}
