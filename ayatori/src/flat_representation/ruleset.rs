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
    rules::{CollectRule, EvidenceSource, MappingRule, OnError, ScalarRule, SendBCRule, SendDMRule},
};

use crate::{
    entities::{
        AnyTag, CollectedTag, ComputedMappingTag, ComputedScalarTag, FirstOfTag, FullName, LocalSignedBCTag,
        LocalSignedDMTag, MappingTag, MergedScalarTag, PartyGroup, ReceivedForwardTag, RemoteSignedTag, RuntimeError,
        ScalarArgumentTag, ScalarTag, SignedValue, ThresholdGroup, TransposedForwardTag, Value, VerifiedForwardTag,
        VerifiedValue,
    },
    graph_representation::{
        Edges, Label, MappingFunction, NodeKind, NodeRef, Shape, check_satisfiable, leaves_first, make_sent_all,
        roots_first,
    },
    traits::SessionParameters,
};

#[cfg(feature = "dev")]
use crate::graph_representation::ScalarFunction;

/// The forwarded label, the original label, and the original senders.
type ForwardedLabels<'a, SP> = (
    &'a Label<SP>,
    &'a Label<SP>,
    &'a BTreeSet<<SP as SessionParameters>::Verifier>,
);

/// The labels of a forwarded message channel (the forwarded one and the original one)
/// and the senders of the original messages, taken from a [`NodeKind::ReceiveForwarded`] node.
fn forwarded_labels<SP: SessionParameters>(node: &NodeRef<SP>) -> Result<ForwardedLabels<'_, SP>, RuntimeError> {
    match &node.node().kind {
        NodeKind::ReceiveForwarded {
            label,
            original_label,
            senders,
        } => Ok((label, original_label, senders)),
        _ => Err(RuntimeError::new(format!(
            "Expected `{}` to be a node receiving forwarded messages",
            node.node().full_name()
        ))),
    }
}

/// The label of a [`NodeKind::ReceiveForwardable`] node.
fn forwardable_label<SP: SessionParameters>(node: &NodeRef<SP>) -> Result<&Label<SP>, RuntimeError> {
    match &node.node().kind {
        NodeKind::ReceiveForwardable { label } => Ok(label),
        _ => Err(RuntimeError::new(format!(
            "Expected `{}` to be a forwardable node",
            node.node().full_name()
        ))),
    }
}

/// The value of the collection of the original messages to be forwarded:
/// the signed values (stored as verified ones), keyed by the original sender.
fn make_forwarded_payload<SP: SessionParameters>(
    entries: BTreeMap<SP::Verifier, Value>,
) -> Result<Value, RuntimeError> {
    let payload = entries
        .into_iter()
        .map(|(id, value)| {
            let signed_value = value.downcast_ref::<VerifiedValue<SP>>()?.clone().unverify();
            Ok((id, signed_value))
        })
        .collect::<Result<BTreeMap<SP::Verifier, SignedValue<SP>>, RuntimeError>>()?;
    Ok(Value::new(payload))
}

/// The value of the collection of verified forwarded messages: the erased entries as they are.
#[expect(clippy::unnecessary_wraps, reason = "has to match the `MakeCollected` signature")]
fn make_erased_collection<SP: SessionParameters>(
    entries: BTreeMap<SP::Verifier, Value>,
) -> Result<Value, RuntimeError> {
    Ok(Value::new(entries))
}

/// What the evidence verifier needs to know about the collected forwarded messages
/// it receives in the evidence (instead of computing them).
#[derive_where::derive_where(Debug)]
pub(crate) struct ForwardedLeaf<SP: SessionParameters> {
    /// The label every forwarded value must have.
    pub(crate) original_label: FullName,
    /// The forwarded values must come from a quorum of these.
    pub(crate) forwarders: Box<dyn PartyGroup<SP::Verifier>>,
}

/// The name of the slot holding the RNG source.
const RNG_SLOT_NAME: &str = "rng";

/// What the ruleset is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Executing the protocol: the root is the output node.
    Execution,
    /// Verifying evidence: the root is the failed node, and only its arguments are computed
    /// (dependencies only affect *when* something is computed, not *what*).
    Verification,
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
    let full_name = inner.full_name();
    let arg_slot = |arg: &NodeRef<SP>| {
        // Cannot fail if the nodes are processed leaves first.
        slots
            .get(&arg.id())
            .cloned()
            .ok_or_else(|| RuntimeError::new(format!("The slot of `{}` is not known yet", arg.node().full_name())))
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
        NodeKind::PublicInput { .. } | NodeKind::SecretInput => ScalarArgumentTag::from_full_name(full_name).into(),
        NodeKind::Rng => ScalarArgumentTag::new(RNG_SLOT_NAME).into(),
        NodeKind::ComputeScalar { .. } | NodeKind::Fork { .. } | NodeKind::ForkOutput { .. } => {
            ComputedScalarTag::from_full_name(full_name).into()
        }
        NodeKind::ComputeMapping { .. } => ComputedMappingTag::from_full_name(full_name).into(),
        NodeKind::Merge { left, right, .. } => {
            MergedScalarTag::new(&format!("{}-or-{}", scalar_slot(left)?, scalar_slot(right)?)).into()
        }
        NodeKind::Collect { arg, disambiguator, .. } => {
            CollectedTag::new(mapping_slot(arg)?, disambiguator.as_deref()).into()
        }
        NodeKind::SendBroadcast { label, .. } | NodeKind::SendForwarded { label, .. } => {
            LocalSignedBCTag::from_full_name(label.full_name())
                .to_broadcast_message_sent()
                .into()
        }
        NodeKind::SendDirect { label, .. } => LocalSignedDMTag::from_full_name(label.full_name())
            .to_direct_message_sent()
            .to_sent_all()
            .into(),
        NodeKind::ReceiveBroadcast { label } | NodeKind::ReceiveDirect { label } => {
            RemoteSignedTag::from_full_name(label.full_name()).to_received().into()
        }
        NodeKind::ReceiveForwardable { label } => RemoteSignedTag::from_full_name(label.full_name()).into(),
        NodeKind::UnpackForwardable { arg } => RemoteSignedTag::from_full_name(forwardable_label(arg)?.full_name())
            .to_received()
            .into(),
        NodeKind::ReceiveForwarded { label, .. } => VerifiedForwardTag::from_full_name(label.full_name()).into(),
        NodeKind::CollectForwarded { arg, disambiguator, .. } => {
            let (label, _, _) = forwarded_labels(arg)?;
            ReceivedForwardTag::new(label.full_name(), disambiguator.as_deref()).into()
        }
        NodeKind::FirstOf { left, right } => {
            FirstOfTag::new(&format!("{}, {}", scalar_slot(left)?, scalar_slot(right)?)).into()
        }
    };
    Ok(slot)
}

/// The slots of the internal nodes a node expands into that can fail (and therefore be referenced by evidence),
/// besides the node's own slot.
fn internal_slots<SP: SessionParameters>(node: &NodeRef<SP>) -> Vec<AnyTag> {
    match &node.node().kind {
        NodeKind::ReceiveForwardable { label } | NodeKind::ReceiveForwarded { label, .. } => {
            Vec::from([RemoteSignedTag::from_full_name(label.full_name()).to_received().into()])
        }
        _ => Vec::new(),
    }
}

/// Finds the node of the graph with the output node `root` whose value is stored in the slot `tag`.
pub(crate) fn find_node<SP: SessionParameters>(root: &NodeRef<SP>, tag: &AnyTag) -> Result<NodeRef<SP>, RuntimeError> {
    let mut slots = BTreeMap::new();
    for node in leaves_first(root, Edges::All) {
        let slot = node_slot(&node, &slots)?;
        if &slot == tag || internal_slots(&node).contains(tag) {
            return Ok(node);
        }
        slots.insert(node.id(), slot);
    }
    Err(RuntimeError::new(format!("Node `{tag}` was not found in the graph")))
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
        // Secret input leaves are stand-ins for the values filled in when the session starts,
        // so several nodes for the same input are allowed.
        let leaf_kind = match node.node().kind {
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
    propagate_groups_from(root, Edges::All, BTreeSet::new())
}

/// Same as [`propagate_groups`], but with the root getting `root_ids` if it is a mapping.
fn propagate_groups_from<SP: SessionParameters>(
    root: &NodeRef<SP>,
    edges: Edges,
    root_ids: BTreeSet<SP::Verifier>,
) -> BTreeMap<usize, BTreeSet<SP::Verifier>> {
    let mut groups = BTreeMap::<usize, BTreeSet<SP::Verifier>>::new();
    let has_entries = |node: &NodeRef<SP>| matches!(node.node().kind.shape(), Shape::Mapping | Shape::Forwardable);
    if has_entries(root) {
        groups.insert(root.id(), root_ids);
    }

    // Roots first: by the time we get to a node, all the nodes using it have been processed.
    for node in roots_first(root, edges) {
        let kind = &node.node().kind;
        let (ids, args) = match kind {
            NodeKind::Collect { arg, group, .. } => (group.ids().clone(), Vec::from([arg])),
            NodeKind::SendDirect { arg, destinations, .. } => (destinations.clone(), Vec::from([arg])),
            NodeKind::SendForwarded { arg, senders, .. } => (senders.clone(), Vec::from([arg])),
            NodeKind::CollectForwarded { arg, forwarders, .. } => (forwarders.ids().clone(), Vec::from([arg])),
            _ if kind.shape() == Shape::Mapping => (groups.get(&node.id()).cloned().unwrap_or_default(), kind.args()),
            _ => continue,
        };
        for arg in args {
            if has_entries(arg) {
                groups.entry(arg.id()).or_default().extend(ids.iter().cloned());
            }
        }
    }

    groups
}

/// The messages that the value of `node` is computed from (the evidence for a provable failure of `node`).
///
/// Collected forwarded messages are taken as they are (they consist of the values signed by the original sender),
/// without going further to the forwarded messages they were extracted from.
fn evidence_sources<SP: SessionParameters>(node: &NodeRef<SP>) -> BTreeSet<EvidenceSource> {
    let mut sources = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut stack = Vec::from([node.clone()]);
    while let Some(node) = stack.pop() {
        if !visited.insert(node.id()) {
            continue;
        }
        match &node.node().kind {
            NodeKind::ReceiveBroadcast { label }
            | NodeKind::ReceiveDirect { label }
            | NodeKind::ReceiveForwardable { label } => {
                sources.insert(EvidenceSource::Message(label.full_name()));
            }
            NodeKind::CollectForwarded { arg, disambiguator, .. } => {
                if let Ok((label, _, _)) = forwarded_labels(arg) {
                    sources.insert(EvidenceSource::Forwarded(TransposedForwardTag::new(
                        label.full_name(),
                        disambiguator.as_deref(),
                    )));
                }
            }
            kind => stack.extend(kind.args().into_iter().cloned()),
        }
    }
    sources
}

#[derive_where::derive_where(Debug)]
pub(crate) struct Ruleset<SP: SessionParameters> {
    output_tag: AnyTag,
    scalar_rules: Vec<ScalarRule<SP>>,
    collect_rules: Vec<CollectRule<SP>>,
    mapping_rules: Vec<MappingRule<SP>>,
    send_bc_rules: Vec<SendBCRule<SP>>,
    send_dm_rules: Vec<SendDMRule<SP>>,
    public_values: Vec<(ScalarTag, Value)>,
    secret_inputs: BTreeMap<String, ScalarArgumentTag>,
    rng_slot: Option<ScalarArgumentTag>,
    /// Collected forwarded messages taken from the evidence (only in verification mode).
    forwarded_leaves: BTreeMap<TransposedForwardTag, ForwardedLeaf<SP>>,
}

impl<SP: SessionParameters> Ruleset<SP> {
    /// Expands the user-facing nodes of the graph with the output node `root` into rules
    /// (as described in the "Internal checks and expansions" chapter of the book).
    pub fn new(root: &NodeRef<SP>) -> Result<Self, RuntimeError> {
        if root.node().kind.shape() != Shape::Scalar {
            return Err(RuntimeError::new(format!(
                "The output node `{}` must be a scalar",
                root.node().full_name()
            )));
        }
        Self::new_inner(root, Mode::Execution, &|node| propagate_groups(node))
    }

    /// Creates the rules for re-running the provable `mf-a` node `target` for the entry `guilty_party`
    /// (to verify the evidence of its failure).
    ///
    /// Only the nodes `target` is computed from are included, and the dependencies are ignored.
    pub fn new_for_verification(target: &NodeRef<SP>, guilty_party: &SP::Verifier) -> Result<Self, RuntimeError> {
        let provable = match &target.node().kind {
            NodeKind::ComputeMapping { function, .. } => matches!(function, MappingFunction::Provable(_)),
            NodeKind::ReceiveBroadcast { .. }
            | NodeKind::ReceiveDirect { .. }
            | NodeKind::ReceiveForwardable { .. }
            | NodeKind::UnpackForwardable { .. }
            | NodeKind::ReceiveForwarded { .. }
            | NodeKind::CollectForwarded { .. } => true,
            _ => false,
        };
        if !provable {
            return Err(RuntimeError::new(format!(
                "Node `{}` cannot have provable failures",
                target.node().full_name()
            )));
        }
        let ids = BTreeSet::from([guilty_party.clone()]);
        Self::new_inner(target, Mode::Verification, &|node| {
            propagate_groups_from(node, Edges::ArgsOnly, ids.clone())
        })
    }

    fn new_inner(
        root: &NodeRef<SP>,
        mode: Mode,
        groups: &impl Fn(&NodeRef<SP>) -> BTreeMap<usize, BTreeSet<SP::Verifier>>,
    ) -> Result<Self, RuntimeError> {
        let edges = match mode {
            Mode::Execution => Edges::All,
            Mode::Verification => Edges::ArgsOnly,
        };
        let groups = groups(root);
        let possible_ids = |node: &NodeRef<SP>| groups.get(&node.id()).cloned().unwrap_or_default();

        let mut slots = BTreeMap::<usize, AnyTag>::new();
        let mut registry = SlotRegistry::default();

        let mut scalar_rules = Vec::new();
        let mut collect_rules = Vec::new();
        let mut mapping_rules = Vec::new();
        let mut send_bc_rules = Vec::new();
        let mut send_dm_rules = Vec::new();
        let mut public_values = Vec::new();
        let mut secret_inputs = BTreeMap::new();
        let mut rng_slot = None;
        let mut forwarded_leaves = BTreeMap::new();

        // Leaves first, so that the slots of the arguments are known by the time we get to a node.
        // (It also makes the sequence of rules more logical in case someone has to look at it during debugging.)
        for node in leaves_first(root, edges) {
            check_satisfiable(&node)?;

            let slot = node_slot(&node, &slots)?;
            registry.register_slot(&node, slot.clone())?;
            slots.insert(node.id(), slot.clone());

            let inner = node.node();
            let full_name = inner.full_name();
            // Cannot fail, since the arguments have been processed before.
            let slot_of = |arg: &NodeRef<SP>| {
                slots.get(&arg.id()).cloned().ok_or_else(|| {
                    RuntimeError::new(format!("The slot of `{}` is not known yet", arg.node().full_name()))
                })
            };
            let scalar_slot_of = |arg: &NodeRef<SP>| match slot_of(arg)? {
                AnyTag::Scalar(tag) => Ok(tag),
                AnyTag::Mapping(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a scalar"))),
            };
            let mapping_slot_of = |arg: &NodeRef<SP>| match slot_of(arg)? {
                AnyTag::Mapping(tag) => Ok(tag),
                AnyTag::Scalar(tag) => Err(RuntimeError::new(format!("Expected `{tag}` to be a mapping"))),
            };
            let dependencies = match mode {
                Mode::Execution => inner
                    .dependencies
                    .iter()
                    .map(scalar_slot_of)
                    .collect::<Result<Vec<_>, _>>()?,
                Mode::Verification => Vec::new(),
            };

            match &inner.kind {
                NodeKind::PublicInput { value } => {
                    let AnyTag::Scalar(store_in) = slot else {
                        return Err(RuntimeError::new(format!(
                            "Unexpected slot `{slot}` for input `{full_name}`"
                        )));
                    };
                    public_values.push((store_in, value.clone()));
                }
                NodeKind::SecretInput => {
                    let AnyTag::Scalar(ScalarTag::Argument(store_in)) = slot else {
                        return Err(RuntimeError::new(format!(
                            "Unexpected slot `{slot}` for input `{full_name}`"
                        )));
                    };
                    secret_inputs.insert(format!("{full_name}"), store_in);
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
                        ComputedScalarTag::from_full_name(full_name),
                        function.clone(),
                        args,
                        dependencies,
                    ));
                }
                NodeKind::ForkOutput { fork, side } => {
                    scalar_rules.push(ScalarRule::new_fork_output(
                        ComputedScalarTag::from_full_name(full_name),
                        ComputedScalarTag::from_full_name(fork.node().full_name()),
                        *side,
                        dependencies,
                    ));
                }
                NodeKind::Merge { left, right, make } => {
                    let AnyTag::Scalar(ScalarTag::Merged(store_in)) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for a merge")));
                    };
                    scalar_rules.push(ScalarRule::new_merge(
                        store_in,
                        scalar_slot_of(left)?,
                        scalar_slot_of(right)?,
                        *make,
                        dependencies,
                    ));
                }
                NodeKind::ComputeMapping { function, args } => {
                    let on_error = match function {
                        MappingFunction::Provable(_) => OnError::CollectEvidence(evidence_sources(&node)),
                        _ => OnError::Escalate,
                    };
                    let args = args.iter().map(slot_of).collect::<Result<Vec<_>, _>>()?;
                    mapping_rules.push(MappingRule::new_compute(
                        ComputedMappingTag::from_full_name(full_name),
                        function.clone(),
                        args,
                        dependencies,
                        &possible_ids(&node),
                        on_error,
                    ));
                }
                NodeKind::Collect { arg, group, make, .. } => {
                    let AnyTag::Scalar(store_in) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for a collect")));
                    };
                    collect_rules.push(CollectRule::new(
                        store_in,
                        mapping_slot_of(arg)?,
                        group.clone_box(),
                        *make,
                        dependencies,
                    ));
                }
                NodeKind::SendBroadcast {
                    label,
                    arg,
                    destinations,
                } => {
                    let message_name = label.full_name();
                    registry.register_outgoing_label(node.id(), message_name.clone())?;
                    let local = LocalSignedBCTag::from_full_name(message_name.clone());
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
                    let message_name = label.full_name();
                    registry.register_outgoing_label(node.id(), message_name.clone())?;
                    let local = LocalSignedDMTag::from_full_name(message_name.clone());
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
                        make_sent_all::<SP>,
                        Vec::new(),
                    ));
                }
                NodeKind::ReceiveBroadcast { label } | NodeKind::ReceiveDirect { label } => {
                    let message_name = label.full_name();
                    registry.register_incoming_label(node.id(), message_name.clone())?;
                    let remote = RemoteSignedTag::from_full_name(message_name.clone());
                    registry.register_slot(&node, remote.clone().into())?;
                    mapping_rules.push(MappingRule::new_deserialize(
                        remote,
                        label.serde_adapter.clone(),
                        matches!(inner.kind, NodeKind::ReceiveDirect { .. }),
                        dependencies,
                        &possible_ids(&node),
                        OnError::CollectEvidence(BTreeSet::from([EvidenceSource::Message(message_name)])),
                    ));
                }
                NodeKind::ReceiveForwardable { label } => {
                    // Same as `ReceiveDirect`, but the received values are kept in the `signed-remote` slot,
                    // which serves as the value of the node.
                    // The deserialized values go to the slot of the corresponding `unpack-forwardable` node,
                    // which does not have any rules of its own.
                    // They are computed even if the node is not used, since forwarding uses them as a precondition.
                    let message_name = label.full_name();
                    registry.register_incoming_label(node.id(), message_name.clone())?;
                    mapping_rules.push(MappingRule::new_deserialize(
                        RemoteSignedTag::from_full_name(message_name.clone()),
                        label.serde_adapter.clone(),
                        true,
                        dependencies,
                        &possible_ids(&node),
                        OnError::CollectEvidence(BTreeSet::from([EvidenceSource::Message(message_name)])),
                    ));
                }
                NodeKind::UnpackForwardable { .. } => {}
                NodeKind::SendForwarded {
                    label,
                    arg,
                    senders,
                    destinations,
                } => {
                    // Collect the original signed values from all of `senders` (but only the ones that passed
                    // the checks of `deserialize-and-check`, otherwise the forwarder could be blamed for them),
                    // and broadcast the collection.
                    let original = RemoteSignedTag::from_full_name(forwardable_label(arg)?.full_name());
                    let message_name = label.full_name();
                    registry.register_outgoing_label(node.id(), message_name.clone())?;
                    let local = LocalSignedBCTag::from_full_name(message_name.clone());
                    registry.register_slot(&node, local.clone().into())?;
                    let collected = CollectedTag::new(original.clone().into(), None);
                    registry.register_slot(&node, collected.clone().into())?;
                    collect_rules.push(CollectRule::new_with_source(
                        collected.clone().into(),
                        original.to_received().into(),
                        original.into(),
                        Box::new(ThresholdGroup::new(senders)),
                        make_forwarded_payload::<SP>,
                        Vec::new(),
                    ));
                    scalar_rules.push(ScalarRule::new_serialize_and_sign(
                        local.clone(),
                        collected.into(),
                        message_name,
                        label.serde_adapter.clone(),
                    ));
                    send_bc_rules.push(SendBCRule::new(local, destinations.clone(), dependencies));
                }
                NodeKind::ReceiveForwarded {
                    label,
                    original_label,
                    senders,
                } => {
                    // Receive the forwarded messages as broadcasts, then check that the values in them
                    // are authentic (failures are blamed on the forwarder, who signed the forwarded message).
                    let message_name = label.full_name();
                    registry.register_incoming_label(node.id(), message_name.clone())?;
                    let remote = RemoteSignedTag::from_full_name(message_name.clone());
                    registry.register_slot(&node, remote.clone().into())?;
                    let evidence = OnError::CollectEvidence(BTreeSet::from([EvidenceSource::Message(message_name)]));
                    mapping_rules.push(MappingRule::new_deserialize(
                        remote.clone(),
                        label.serde_adapter.clone(),
                        false,
                        dependencies,
                        &possible_ids(&node),
                        evidence.clone(),
                    ));
                    let AnyTag::Mapping(MappingTag::VerifiedForward(store_in)) = slot else {
                        return Err(RuntimeError::new(format!(
                            "Unexpected slot `{slot}` for forwarded messages"
                        )));
                    };
                    mapping_rules.push(MappingRule::new_check_forwarded(
                        store_in,
                        remote.to_received(),
                        original_label.full_name(),
                        senders.clone(),
                        &possible_ids(&node),
                        evidence,
                    ));
                }
                NodeKind::CollectForwarded {
                    arg,
                    disambiguator,
                    forwarders,
                    make,
                } => {
                    let (label, original_label, senders) = forwarded_labels(arg)?;
                    let transposed = TransposedForwardTag::new(label.full_name(), disambiguator.as_deref());
                    registry.register_slot(&node, transposed.clone().into())?;
                    match mode {
                        Mode::Execution => {
                            // Collect the verified forwarded messages from a quorum of forwarders,
                            // and rearrange them by the original sender.
                            let verified = VerifiedForwardTag::from_full_name(label.full_name());
                            let collected = CollectedTag::new(verified.clone().into(), disambiguator.as_deref());
                            registry.register_slot(&node, collected.clone().into())?;
                            collect_rules.push(CollectRule::new(
                                collected.clone().into(),
                                verified.into(),
                                forwarders.clone_box(),
                                make_erased_collection::<SP>,
                                dependencies,
                            ));
                            let ids = possible_ids(&node).intersection(senders).cloned().collect();
                            mapping_rules.push(MappingRule::new_transpose(transposed.clone(), collected.into(), &ids));
                        }
                        Mode::Verification => {
                            // The rearranged messages for the guilty party are a part of the evidence.
                            forwarded_leaves.insert(
                                transposed.clone(),
                                ForwardedLeaf {
                                    original_label: original_label.full_name(),
                                    forwarders: forwarders.clone_box(),
                                },
                            );
                        }
                    }
                    mapping_rules.push(MappingRule::new_deserialize_forwarded(
                        transposed.to_received_forward(),
                        transposed.clone(),
                        original_label.serde_adapter.clone(),
                        *make,
                        &possible_ids(&node),
                        OnError::CollectEvidence(BTreeSet::from([EvidenceSource::Forwarded(transposed)])),
                    ));
                }
                NodeKind::FirstOf { left, right } => {
                    let AnyTag::Scalar(ScalarTag::FirstOf(store_in)) = slot else {
                        return Err(RuntimeError::new(format!("Unexpected slot `{slot}` for `first-of`")));
                    };
                    scalar_rules.push(ScalarRule::new_first_of(
                        store_in,
                        scalar_slot_of(left)?,
                        scalar_slot_of(right)?,
                        dependencies,
                    ));
                }
            }
        }

        Ok(Self {
            output_tag: node_slot(root, &slots)?,
            scalar_rules,
            collect_rules,
            mapping_rules,
            send_bc_rules,
            send_dm_rules,
            public_values,
            secret_inputs,
            rng_slot,
            forwarded_leaves,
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

        if matches!(&self.output_tag, AnyTag::Scalar(output_tag) if output_tag == tag) {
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

    /// Replaces the function of the scalar node stored in `tag` with `map(function)` (for testing purposes).
    #[cfg(feature = "dev")]
    pub fn replace_scalar_function(
        &mut self,
        tag: &ComputedScalarTag,
        mut map: impl FnMut(ScalarFunction<SP>) -> ScalarFunction<SP>,
    ) -> Result<(), RuntimeError> {
        let mut found = false;
        for rule in &mut self.scalar_rules {
            found |= rule.replace_function(tag, &mut map);
        }
        if found {
            Ok(())
        } else {
            Err(RuntimeError::new(format!("No computed scalar node `{tag}` found")))
        }
    }

    /// Replaces the function of the mapping node stored in `tag` with `map(function)` (for testing purposes).
    #[cfg(feature = "dev")]
    pub fn replace_mapping_function(
        &mut self,
        tag: &ComputedMappingTag,
        mut map: impl FnMut(MappingFunction<SP>) -> MappingFunction<SP>,
    ) -> Result<(), RuntimeError> {
        let mut found = false;
        for rule in &mut self.mapping_rules {
            found |= rule.replace_function(tag, &mut map);
        }
        if found {
            Ok(())
        } else {
            Err(RuntimeError::new(format!("No computed mapping node `{tag}` found")))
        }
    }

    pub fn public_values(&self) -> &[(ScalarTag, Value)] {
        &self.public_values
    }

    /// The secret inputs required by the graph, by name.
    pub fn secret_inputs(&self) -> &BTreeMap<String, ScalarArgumentTag> {
        &self.secret_inputs
    }

    /// The slot for the RNG source, if the graph uses the RNG.
    pub fn rng_slot(&self) -> Option<&ScalarArgumentTag> {
        self.rng_slot.as_ref()
    }

    /// The collected forwarded messages that are taken from the evidence (in verification mode).
    pub fn forwarded_leaves(&self) -> &BTreeMap<TransposedForwardTag, ForwardedLeaf<SP>> {
        &self.forwarded_leaves
    }

    /// The slot of the output node (in verification mode, the slot of the verified node).
    pub fn output_tag(&self) -> &AnyTag {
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
