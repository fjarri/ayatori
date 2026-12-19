use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use core::fmt::{self, Display};

use super::{
    actions::Action,
    rules::{CollectRule, MappingRule, OnError, ScalarRule, SendBCRule, SendDMRule},
};
use crate::{
    entities::{
        AnyTag, CollectedTag, ComputedMappingTag, ComputedScalarTag, FullName, LocalSignedBCTag, LocalSignedDMTag,
        MappingTag, MergedScalarTag, RemoteSignedTag, RuntimeError, ScalarArgumentTag, ScalarTag, ThresholdGroup,
    },
    traits::SessionParameters,
    typed_graph::{Edges, MappingFunction, NodeKind, NodeRef, Shape, check_satisfiable, leaves_first, roots_first},
};

/// The name of the slot holding the RNG source.
const RNG_SLOT_NAME: &str = "rng";

/// A protocol input (a `public-data` or `secret-data` leaf) that has to be filled in before the execution starts.
#[derive(Debug, Clone)]
pub(crate) struct Input {
    pub(crate) store_in: ScalarArgumentTag,
    pub(crate) secret: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum RulesetStateChange {
    NotChanged,
    ReachedOutput,
    ImpossibleToCollect(Vec<ScalarTag>),
}

/// The storage slot of a node's value (for the nodes that expand into several internal nodes, the last one).
fn node_slot<SP: SessionParameters>(
    node: &NodeRef<SP>,
    slots: &BTreeMap<usize, AnyTag>,
) -> Result<AnyTag, RuntimeError> {
    let inner = node.node();
    let name = inner.name.as_str();
    let arg_slot = |arg: &NodeRef<SP>| {
        // Cannot fail if the nodes are processed leaves first.
        slots
            .get(&arg.id())
            .cloned()
            .ok_or_else(|| RuntimeError::new(format!("The slot of `{}` is not known yet", arg.node().name)))
    };
    let scalar_slot = |arg: &NodeRef<SP>| match arg_slot(arg)? {
        AnyTag::Scalar(tag) => Ok(tag),
        AnyTag::Mapping(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a scalar"))),
    };
    let mapping_slot = |arg: &NodeRef<SP>| match arg_slot(arg)? {
        AnyTag::Mapping(tag) => Ok(tag),
        AnyTag::Scalar(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a mapping"))),
    };

    let slot = match &inner.kind {
        NodeKind::PublicInput | NodeKind::SecretInput => ScalarArgumentTag::new(name).into(),
        NodeKind::Rng => ScalarArgumentTag::new(RNG_SLOT_NAME).into(),
        NodeKind::ComputeScalar { .. } | NodeKind::Fork { .. } | NodeKind::ForkOutput { .. } => {
            ComputedScalarTag::new(name).into()
        }
        NodeKind::ComputeMapping { .. } => ComputedMappingTag::new(name).into(),
        NodeKind::Merge { left, right } => {
            MergedScalarTag::new(&format!("{}-or-{}", scalar_slot(left)?, scalar_slot(right)?)).into()
        }
        NodeKind::Collect { arg, disambiguator, .. } => {
            CollectedTag::new(mapping_slot(arg)?, disambiguator.as_deref()).into()
        }
        NodeKind::SendBroadcast { label, .. } => LocalSignedBCTag::new(&label.name).to_broadcast_message_sent().into(),
        NodeKind::SendDirect { label, .. } => LocalSignedDMTag::new(&label.name)
            .to_direct_message_sent()
            .to_sent_all()
            .into(),
        NodeKind::ReceiveBroadcast { label } | NodeKind::ReceiveDirect { label } => {
            RemoteSignedTag::new(&label.name).to_received().into()
        }
        NodeKind::ReceiveForwardable { .. }
        | NodeKind::UnpackForwardable { .. }
        | NodeKind::SendForwarded { .. }
        | NodeKind::ReceiveForwarded { .. } => {
            return Err(RuntimeError::new(format!(
                "Node `{name}`: forwarding is not supported by the graph processing yet"
            )));
        }
    };
    Ok(slot)
}

/// Keeps track of the storage slots and message labels used by the nodes, to make sure no two nodes share one.
///
/// The guarantee given to the protocol writer is that if all the explicitly given names are distinct,
/// all the slots are distinct; this checks that the names actually were distinct.
#[derive(Debug, Default)]
struct SlotRegistry {
    slots: BTreeMap<AnyTag, (usize, &'static str)>,
    outgoing_labels: BTreeMap<FullName, usize>,
    incoming_labels: BTreeMap<FullName, usize>,
}

impl SlotRegistry {
    fn register_slot<SP: SessionParameters>(&mut self, node: &NodeRef<SP>, slot: AnyTag) -> Result<(), RuntimeError> {
        // Input leaves are stand-ins for the protocol inputs, so several nodes for the same input are allowed.
        let leaf_kind = match node.node().kind {
            NodeKind::PublicInput => "public input",
            NodeKind::SecretInput => "secret input",
            NodeKind::Rng => "RNG",
            _ => "",
        };
        match self.slots.get(&slot) {
            None => {
                self.slots.insert(slot, (node.id(), leaf_kind));
                Ok(())
            }
            Some((id, kind)) if *id == node.id() || (!leaf_kind.is_empty() && *kind == leaf_kind) => Ok(()),
            Some(_) => Err(RuntimeError::new(format!(
                "Two different nodes use the storage slot `{slot}`; the explicitly given names must be distinct"
            ))),
        }
    }

    fn register_label(
        labels: &mut BTreeMap<FullName, usize>,
        direction: &str,
        id: usize,
        label: FullName,
    ) -> Result<(), RuntimeError> {
        match labels.get(&label) {
            None => {
                labels.insert(label, id);
                Ok(())
            }
            Some(existing) if *existing == id => Ok(()),
            Some(_) => Err(RuntimeError::new(format!(
                "The label `{label}` is used by more than one {direction} message"
            ))),
        }
    }

    fn register_outgoing_label(&mut self, id: usize, label: FullName) -> Result<(), RuntimeError> {
        Self::register_label(&mut self.outgoing_labels, "outgoing", id, label)
    }

    fn register_incoming_label(&mut self, id: usize, label: FullName) -> Result<(), RuntimeError> {
        Self::register_label(&mut self.incoming_labels, "incoming", id, label)
    }
}

/// For every mapping node (by node ID), the set of IDs its entries need to be computed for,
/// determined by the sinks that consume it (`collect` and `send-direct-message`).
fn propagate_groups<SP: SessionParameters>(root: &NodeRef<SP>) -> BTreeMap<usize, BTreeSet<SP::Verifier>> {
    let mut groups = BTreeMap::<usize, BTreeSet<SP::Verifier>>::new();

    // Roots first: by the time we get to a node, all the nodes using it have been processed.
    for node in roots_first(root, Edges::All) {
        let kind = &node.node().kind;
        let (ids, args) = match kind {
            NodeKind::Collect { arg, group, .. } => (group.ids().clone(), Vec::from([arg])),
            NodeKind::SendDirect { arg, destinations, .. } => (destinations.clone(), Vec::from([arg])),
            _ if kind.shape() == Shape::Mapping => (groups.get(&node.id()).cloned().unwrap_or_default(), kind.args()),
            _ => continue,
        };
        for arg in args {
            if arg.node().kind.shape() == Shape::Mapping {
                groups.entry(arg.id()).or_default().extend(ids.iter().cloned());
            }
        }
    }

    groups
}

/// The labels of the messages that the value of `node` is computed from
/// (the evidence for a provable failure of `node`).
fn evidence_labels<SP: SessionParameters>(node: &NodeRef<SP>) -> BTreeSet<FullName> {
    leaves_first(node, Edges::ArgsOnly)
        .iter()
        .filter_map(|node| match &node.node().kind {
            NodeKind::ReceiveBroadcast { label } | NodeKind::ReceiveDirect { label } => {
                Some(FullName::new(&label.name))
            }
            _ => None,
        })
        .collect()
}

#[derive_where::derive_where(Debug)]
pub(crate) struct Ruleset<SP: SessionParameters> {
    output_tag: ScalarTag,
    scalar_rules: Vec<ScalarRule<SP>>,
    collect_rules: Vec<CollectRule<SP>>,
    mapping_rules: Vec<MappingRule<SP>>,
    send_bc_rules: Vec<SendBCRule<SP>>,
    send_dm_rules: Vec<SendDMRule<SP>>,
    inputs: BTreeMap<String, Input>,
    rng_slot: Option<ScalarArgumentTag>,
}

impl<SP: SessionParameters> Ruleset<SP> {
    /// Expands the user-facing nodes of the graph with the output node `root` into rules
    /// (as described in the "Internal checks and expansions" chapter of the book).
    pub fn new(root: &NodeRef<SP>) -> Result<Self, RuntimeError> {
        if root.node().kind.shape() != Shape::Scalar {
            return Err(RuntimeError::new(format!(
                "The output node `{}` must be a scalar",
                root.node().name
            )));
        }

        let groups = propagate_groups(root);
        let possible_ids = |node: &NodeRef<SP>| groups.get(&node.id()).cloned().unwrap_or_default();

        let mut slots = BTreeMap::<usize, AnyTag>::new();
        let mut registry = SlotRegistry::default();

        let mut scalar_rules = Vec::new();
        let mut collect_rules = Vec::new();
        let mut mapping_rules = Vec::new();
        let mut send_bc_rules = Vec::new();
        let mut send_dm_rules = Vec::new();
        let mut inputs = BTreeMap::new();
        let mut rng_slot = None;

        // Leaves first, so that the slots of the arguments are known by the time we get to a node.
        // (It also makes the sequence of rules more logical in case someone has to look at it during debugging.)
        for node in leaves_first(root, Edges::All) {
            check_satisfiable(&node)?;

            let slot = node_slot(&node, &slots)?;
            registry.register_slot(&node, slot.clone())?;
            slots.insert(node.id(), slot.clone());

            let inner = node.node();
            let name = inner.name.as_str();
            // Cannot fail, since the arguments have been processed before.
            let slot_of = |arg: &NodeRef<SP>| {
                slots
                    .get(&arg.id())
                    .cloned()
                    .ok_or_else(|| RuntimeError::new(format!("The slot of `{}` is not known yet", arg.node().name)))
            };
            let scalar_slot_of = |arg: &NodeRef<SP>| match slot_of(arg)? {
                AnyTag::Scalar(tag) => Ok(tag),
                AnyTag::Mapping(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a scalar"))),
            };
            let mapping_slot_of = |arg: &NodeRef<SP>| match slot_of(arg)? {
                AnyTag::Mapping(tag) => Ok(tag),
                AnyTag::Scalar(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a mapping"))),
            };
            let dependencies = inner
                .dependencies
                .iter()
                .map(scalar_slot_of)
                .collect::<Result<Vec<_>, _>>()?;

            match &inner.kind {
                NodeKind::PublicInput | NodeKind::SecretInput => {
                    let AnyTag::Scalar(ScalarTag::Argument(store_in)) = slot else {
                        return Err(RuntimeError::new(format!(
                            "Unexpected slot `{slot}` for input `{name}`"
                        )));
                    };
                    let secret = matches!(inner.kind, NodeKind::SecretInput);
                    inputs.insert(name.into(), Input { store_in, secret });
                }
                NodeKind::Rng => {
                    let AnyTag::Scalar(ScalarTag::Argument(store_in)) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for the RNG")));
                    };
                    rng_slot = Some(store_in);
                }
                NodeKind::ComputeScalar { function, args } | NodeKind::Fork { function, args } => {
                    let args = args.iter().map(scalar_slot_of).collect::<Result<Vec<_>, _>>()?;
                    scalar_rules.push(ScalarRule::new_compute(
                        ComputedScalarTag::new(name),
                        function.clone(),
                        args,
                        dependencies,
                    ));
                }
                NodeKind::ForkOutput { fork, side } => {
                    scalar_rules.push(ScalarRule::new_fork_output(
                        ComputedScalarTag::new(name),
                        ComputedScalarTag::new(&fork.node().name),
                        *side,
                        dependencies,
                    ));
                }
                NodeKind::Merge { left, right } => {
                    let AnyTag::Scalar(ScalarTag::Merged(store_in)) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for a merge")));
                    };
                    scalar_rules.push(ScalarRule::new_merge(
                        store_in,
                        scalar_slot_of(left)?,
                        scalar_slot_of(right)?,
                        dependencies,
                    ));
                }
                NodeKind::ComputeMapping { function, args } => {
                    let on_error = match function {
                        MappingFunction::Provable(_) => OnError::CollectEvidence(evidence_labels(&node)),
                        _ => OnError::Escalate,
                    };
                    let args = args.iter().map(slot_of).collect::<Result<Vec<_>, _>>()?;
                    mapping_rules.push(MappingRule::new_compute(
                        ComputedMappingTag::new(name),
                        function.clone(),
                        args,
                        dependencies,
                        &possible_ids(&node),
                        on_error,
                    ));
                }
                NodeKind::Collect { arg, group, .. } => {
                    let AnyTag::Scalar(store_in) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for a collect")));
                    };
                    collect_rules.push(CollectRule::new(
                        store_in,
                        mapping_slot_of(arg)?,
                        group.clone_box(),
                        dependencies,
                    ));
                }
                NodeKind::SendBroadcast {
                    label,
                    arg,
                    destinations,
                } => {
                    let message_name = FullName::new(&label.name);
                    registry.register_outgoing_label(node.id(), message_name.clone())?;
                    let local = LocalSignedBCTag::new(&label.name);
                    registry.register_slot(&node, local.clone().into())?;
                    scalar_rules.push(ScalarRule::new_serialize_and_sign(
                        local.clone(),
                        scalar_slot_of(arg)?,
                        message_name,
                        label.serde_adapter.clone(),
                    ));
                    send_bc_rules.push(SendBCRule::new(local, destinations.clone(), dependencies));
                }
                NodeKind::SendDirect {
                    label,
                    arg,
                    destinations,
                } => {
                    let message_name = FullName::new(&label.name);
                    registry.register_outgoing_label(node.id(), message_name.clone())?;
                    let local = LocalSignedDMTag::new(&label.name);
                    let sent = local.to_direct_message_sent();
                    registry.register_slot(&node, local.clone().into())?;
                    registry.register_slot(&node, sent.clone().into())?;
                    mapping_rules.push(MappingRule::new_serialize_and_sign(
                        local.clone(),
                        mapping_slot_of(arg)?,
                        message_name,
                        label.serde_adapter.clone(),
                        destinations,
                    ));
                    send_dm_rules.push(SendDMRule::new(local, dependencies, destinations));
                    collect_rules.push(CollectRule::new(
                        sent.to_sent_all().into(),
                        sent.into(),
                        Box::new(ThresholdGroup::new(destinations)),
                        Vec::new(),
                    ));
                }
                NodeKind::ReceiveBroadcast { label } | NodeKind::ReceiveDirect { label } => {
                    let message_name = FullName::new(&label.name);
                    registry.register_incoming_label(node.id(), message_name.clone())?;
                    let remote = RemoteSignedTag::new(&label.name);
                    registry.register_slot(&node, remote.clone().into())?;
                    mapping_rules.push(MappingRule::new_deserialize(
                        remote,
                        label.serde_adapter.clone(),
                        matches!(inner.kind, NodeKind::ReceiveDirect { .. }),
                        dependencies,
                        &possible_ids(&node),
                        OnError::CollectEvidence(BTreeSet::from([message_name])),
                    ));
                }
                NodeKind::ReceiveForwardable { .. }
                | NodeKind::UnpackForwardable { .. }
                | NodeKind::SendForwarded { .. }
                | NodeKind::ReceiveForwarded { .. } => {
                    // `node_slot()` has already returned an error for these.
                    return Err(RuntimeError::new(format!(
                        "Node `{name}`: forwarding is not supported by the graph processing yet"
                    )));
                }
            }
        }

        let AnyTag::Scalar(output_tag) = node_slot(root, &slots)? else {
            return Err(RuntimeError::new("The output node must be a scalar"));
        };

        Ok(Self {
            output_tag,
            scalar_rules,
            collect_rules,
            mapping_rules,
            send_bc_rules,
            send_dm_rules,
            inputs,
            rng_slot,
        })
    }

    #[must_use]
    pub fn update_with_banned_party(&mut self, id: &SP::Verifier) -> RulesetStateChange {
        let mut impossible_collects = Vec::new();
        for rule in &mut self.collect_rules {
            rule.update_with_banned_party(id);
            if !rule.is_satisfiable() {
                impossible_collects.push(rule.store_in().clone());
            }
        }

        if impossible_collects.is_empty() {
            RulesetStateChange::NotChanged
        } else {
            RulesetStateChange::ImpossibleToCollect(impossible_collects)
        }
    }

    #[must_use]
    pub fn update_with_scalar_ready(&mut self, tag: &ScalarTag) -> RulesetStateChange {
        for rule in &mut self.scalar_rules {
            rule.update_with_scalar_ready(tag);
        }

        for rule in &mut self.collect_rules {
            rule.update_with_scalar_ready(tag);
        }

        for rule in &mut self.mapping_rules {
            rule.update_with_scalar_ready(tag);
        }

        for rule in &mut self.send_bc_rules {
            rule.update_with_scalar_ready(tag);
        }

        for rule in &mut self.send_dm_rules {
            rule.update_with_scalar_ready(tag);
        }

        if tag == &self.output_tag {
            RulesetStateChange::ReachedOutput
        } else {
            RulesetStateChange::NotChanged
        }
    }

    pub fn update_with_element_ready(&mut self, tag: &MappingTag, id: &SP::Verifier) {
        for rule in &mut self.collect_rules {
            rule.update_with_element_ready(tag, id);
        }

        for rule in &mut self.mapping_rules {
            rule.update_with_element_ready(tag, id);
        }

        for rule in &mut self.send_dm_rules {
            rule.update_with_element_ready(tag, id);
        }
    }

    fn pop_scalar_action(&mut self) -> Option<Action<SP>> {
        self.scalar_rules
            .extract_if(.., |rule| rule.is_satisfied())
            .next()
            .map(ScalarRule::into_action)
    }

    fn pop_collect_action(&mut self) -> Option<Action<SP>> {
        self.collect_rules
            .extract_if(.., |rule| rule.is_satisfied())
            .next()
            .map(CollectRule::into_action)
    }

    fn pop_bc_send_action(&mut self) -> Option<Action<SP>> {
        self.send_bc_rules
            .extract_if(.., |rule| rule.is_satisfied())
            .next()
            .map(SendBCRule::into_action)
    }

    fn pop_dm_send_action(&mut self) -> Option<Action<SP>> {
        for rule in &mut self.send_dm_rules.iter_mut() {
            if let Some(id) = rule.pop_satisfied() {
                return Some(rule.make_action(id));
            }
        }

        None
    }

    fn pop_mapping_action(&mut self) -> Option<Action<SP>> {
        for rule in &mut self.mapping_rules.iter_mut() {
            if let Some(id) = rule.pop_satisfied() {
                return Some(rule.make_action(id));
            }
        }

        None
    }

    pub fn pop_action(&mut self) -> Option<Action<SP>> {
        self.pop_scalar_action()
            .or_else(|| self.pop_collect_action())
            .or_else(|| self.pop_mapping_action())
            .or_else(|| self.pop_bc_send_action())
            .or_else(|| self.pop_dm_send_action())
    }

    /// The protocol inputs required by the graph, by name.
    pub fn inputs(&self) -> &BTreeMap<String, Input> {
        &self.inputs
    }

    /// The slot for the RNG source, if the graph uses the RNG.
    pub fn rng_slot(&self) -> Option<&ScalarArgumentTag> {
        self.rng_slot.as_ref()
    }

    pub fn output_tag(&self) -> &ScalarTag {
        &self.output_tag
    }
}

impl<SP: SessionParameters> Display for Ruleset<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        writeln!(f, "Mapping rules:")?;
        for rule in &self.mapping_rules {
            writeln!(f, "{rule}")?;
        }
        for rule in &self.send_dm_rules {
            writeln!(f, "{rule}")?;
        }

        writeln!(f, "Scalar rules:")?;
        for rule in &self.scalar_rules {
            writeln!(f, "{rule}")?;
        }
        for rule in &self.send_bc_rules {
            writeln!(f, "{rule}")?;
        }
        for rule in &self.collect_rules {
            writeln!(f, "{rule}")?;
        }
        Ok(())
    }
}
