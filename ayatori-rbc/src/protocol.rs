use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    vec::Vec,
};

use ayatori::protocol_author_api::{
    BuildContext, Collection, MaybeAttributableError, MessageValue, Node, Opq, PartyGroup, RuntimeError, Scalar,
    SenderError, SessionParameters, ThresholdGroup, WeakensTo, broadcast_message, collect, collect_into,
    compute_mapping_opaque, compute_mapping_provable, compute_scalar_opaque, compute_scalar_public, direct_message,
    first_of, forwarded_message,
};

use super::{
    merkle_tree::{MerkleBranch, MerkleRoot, MerkleTree},
    sharding::{self, FullShardSet, Scheme, Shard},
};

/// The message the sender sends to each receiver: the receiver's shard and the proof that it belongs to the set.
#[derive_where::derive_where(Debug, Clone, Serialize, Deserialize)]
struct ValueMessage<SP: SessionParameters> {
    scheme: Scheme,
    shard: Shard,
    branch: MerkleBranch<SP::Digest>,
}

/// Shards that were checked to belong to the same set (the same scheme and Merkle root).
#[derive_where::derive_where(Debug, Clone)]
struct CheckedShards<SP: SessionParameters> {
    scheme: Scheme,
    root: MerkleRoot<SP::Digest>,
    shards: Vec<Shard>,
}

fn make_value_message<SP: SessionParameters>(
    id: &SP::Verifier,
    receivers_to_indices: &BTreeMap<SP::Verifier, usize>,
    scheme: Scheme,
    shards: &FullShardSet,
    merkle_tree: &MerkleTree<SP::Digest>,
) -> Result<ValueMessage<SP>, RuntimeError> {
    let idx = receivers_to_indices
        .get(id)
        .ok_or_else(|| RuntimeError::new(format!("{id:?} not found in the list of receivers")))?;

    let shard = shards
        .as_ref()
        .get(*idx)
        .ok_or_else(|| RuntimeError::new(format!("{id:?} is expected to be present in the generated shards")))?
        .clone();
    let branch = merkle_tree.branch(*idx);
    Ok(ValueMessage { scheme, shard, branch })
}

/// Checks that the values the sender sent to different receivers (as forwarded to us by them)
/// are shards of the same set.
///
/// Since all the values are signed by the sender, a failure is provable.
fn check_shards<SP: SessionParameters>(
    receivers_to_indices: &BTreeMap<SP::Verifier, usize>,
    values: &Collection<SP, ValueMessage<SP>>,
) -> Result<CheckedShards<SP>, MaybeAttributableError<SenderError>> {
    let (_id, first) = values
        .iter()
        .next()
        .ok_or_else(|| RuntimeError::new("The collection of forwarded values cannot be empty"))?;

    let mut shards = Vec::with_capacity(values.len());
    for (forwarder, value) in values.iter() {
        if value.scheme != first.scheme {
            return Err(SenderError::new("Scheme mismatch").into());
        }
        if value.branch.root() != first.branch.root() {
            return Err(SenderError::new("Root mismatch").into());
        }
        let idx = receivers_to_indices
            .get(forwarder)
            .ok_or_else(|| RuntimeError::new(format!("{forwarder:?} not found in the list of receivers")))?;
        if !value.branch.verify(*idx, &value.shard) {
            return Err(SenderError::new("Branch verification failed").into());
        }
        shards.push(value.shard.clone());
    }

    Ok(CheckedShards {
        scheme: first.scheme,
        root: first.branch.root().clone(),
        shards,
    })
}

/// Checks that the shards are consistent, and that the full set interpolated from them
/// has the same Merkle root as the one the sender committed to.
fn interpolate_and_check_root<SP: SessionParameters>(
    receivers_to_indices: &BTreeMap<SP::Verifier, usize>,
    values: &Collection<SP, ValueMessage<SP>>,
) -> Result<(), MaybeAttributableError<SenderError>> {
    let checked = check_shards(receivers_to_indices, values)?;

    let all_shards = sharding::interpolate(checked.scheme, checked.shards.iter())
        .map_err(|error| SenderError::new(format!("Failed to interpolate the shards: {error}")))?;
    let tree = MerkleTree::new(all_shards.as_numbered_shards())?;

    if tree.root() != checked.root {
        return Err(SenderError::new("Merkle root mismatch").into());
    }

    Ok(())
}

/// Build data for the RBC protocol
#[derive_where::derive_where(Debug, Clone)]
pub struct BuildData<SP: SessionParameters> {
    sender: SP::Verifier,
    receivers: BTreeSet<SP::Verifier>,
    max_faulty_parties: usize,
}

impl<SP: SessionParameters> BuildData<SP> {
    /// Creates the new build data.
    ///
    /// `max_faulty_parties` must be such that `max_faulty_parties * 3 + 1 <= len(receivers)`.
    pub fn new(
        receivers: &BTreeSet<SP::Verifier>,
        sender: &SP::Verifier,
        max_faulty_parties: usize,
    ) -> Result<Self, RuntimeError> {
        let min_receivers = max_faulty_parties
            .checked_mul(3)
            .and_then(|x| x.checked_add(1))
            .ok_or_else(|| RuntimeError::new("`max_faulty_parties` is too large"))?;
        if receivers.len() < min_receivers {
            return Err(RuntimeError::new(
                "`max_faulty_parties` is too large: at least `3 * max_faulty_parties + 1` receivers are needed",
            ));
        }

        Ok(Self {
            sender: sender.clone(),
            receivers: receivers.clone(),
            max_faulty_parties,
        })
    }

    /// The sender and all the receivers.
    pub fn all_parties(&self) -> BTreeSet<SP::Verifier> {
        let mut result = self.receivers.clone();
        result.insert(self.sender.clone());
        result
    }
}

/// Builds the graph of the reliable threshold broadcast protocol for the party `context.my_id()`.
///
/// The sender must provide the value to broadcast in `to_broadcast` (it is ignored for other parties).
/// The receivers output `Some(value)`, and the sender, if it is not one of the receivers, outputs `None`.
///
/// Wrap the call in [`with_prefix`](ayatori::protocol_author_api::with_prefix) to use the protocol as a part of another one.
pub fn reliable_broadcast<SP, C, T>(
    context: &BuildContext<SP>,
    build_data: &BuildData<SP>,
    to_broadcast: Option<&Node<C, Scalar<SP, T>>>,
) -> Result<Node<Opq, Scalar<SP, Option<T>>>, RuntimeError>
where
    SP: SessionParameters,
    C: WeakensTo<Opq>,
    T: MessageValue,
{
    let my_id = context.my_id();
    let is_sender = &build_data.sender == my_id;
    let is_receiver = build_data.receivers.contains(my_id);

    let (message_value_out, message_value_in) = direct_message::<SP, ValueMessage<SP>>("value");
    let (message_echo_out, message_echo_in) = forwarded_message::<SP, ValueMessage<SP>>("echo");
    let (message_ready_out, message_ready_in) = broadcast_message::<SP, ()>("ready");

    let receivers = &build_data.receivers;
    let n = receivers.len();
    let f = build_data.max_faulty_parties;

    let no_overflow = "no overflow as enforced by BuildData::new()";
    // TODO (#94): this is not a complete implementation of the RBC from Honey Badger BFT (Miller et al., Figure 2).
    // In particular, `ready` messages do not carry the Merkle root, so "2f+1 matching `ready(h)`" is approximated
    // by "any 2f+1 `ready`" (a quorum of equal values cannot be expressed with `collect` yet).
    // A sender that sends different roots to different parties is provably blamed when the echoes are checked.
    let num_echoes_to_finalize = n.checked_sub(f.checked_mul(2).expect(no_overflow)).expect(no_overflow);
    let num_echoes_to_check_root = n.checked_sub(f).expect(no_overflow);
    let num_readies_to_send_ready = f.checked_add(1).expect(no_overflow);
    let num_readies_to_finalize = f.checked_mul(2).expect(no_overflow).checked_add(1).expect(no_overflow);

    let receivers_to_indices = receivers
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.clone(), idx))
        .collect::<BTreeMap<_, _>>();

    let shards_sent = if is_sender {
        let to_broadcast = to_broadcast.ok_or_else(|| RuntimeError::new("The sender must provide a value"))?;
        let scheme_and_shards = compute_scalar_opaque("scheme_and_shards", to_broadcast, move |value| {
            Ok(sharding::new_set::<SP::WireFormat, _>(
                value,
                n,
                num_echoes_to_finalize,
            )?)
        });
        let merkle_tree = compute_scalar_opaque("merkle_tree", &scheme_and_shards, |(_scheme, shards)| {
            Ok(MerkleTree::<SP::Digest>::new(shards.as_numbered_shards())?)
        });
        let indices = receivers_to_indices.clone();
        let value_messages = compute_mapping_opaque(
            "value_messages",
            (&scheme_and_shards, &merkle_tree),
            move |id, ((scheme, shards), merkle_tree)| {
                Ok(make_value_message(id, &indices, *scheme, shards, merkle_tree)?)
            },
        );
        Some(message_value_out.send(&value_messages, receivers))
    } else {
        None
    };

    let output = if is_receiver {
        let sender_group = ThresholdGroup::new(&BTreeSet::from([build_data.sender.clone()]));

        // Echo the value received from the sender to all the receivers.
        let value = message_value_in.receive_forwardable();
        let echo_sent = message_echo_out.send(&value, sender_group.ids(), receivers);

        // `echoes[sender].get(b)` is the value the sender sent to `b`, as forwarded to us by `b`.
        let echoes = message_echo_in.receive("value", sender_group.ids());
        let echoes_to_check_root = echoes.collect_into(
            "to_check_root",
            &ThresholdGroup::new_threshold(receivers, num_echoes_to_check_root),
        );
        let echoes_to_finalize = echoes.collect_into(
            "to_finalize",
            &ThresholdGroup::new_threshold(receivers, num_echoes_to_finalize),
        );

        let indices = receivers_to_indices.clone();
        let root_checked = compute_mapping_provable("root_checked", &echoes_to_check_root, move |_id, values| {
            interpolate_and_check_root(&indices, values)
        });
        let root_checked = collect(&root_checked, &sender_group).when(&echo_sent)?;

        let ready_received = message_ready_in.receive();
        let readies_to_send_ready = collect_into(
            "to_send_ready",
            &ready_received,
            &ThresholdGroup::new_threshold(receivers, num_readies_to_send_ready),
        );
        let readies_to_finalize = collect_into(
            "readies_to_finalize",
            &ready_received,
            &ThresholdGroup::new_threshold(receivers, num_readies_to_finalize),
        );

        // Send `ready` when the root is checked, or when enough other parties have sent theirs.
        let ready = compute_scalar_public("ready", (), |()| Ok(()));
        let ready_sent = message_ready_out
            .send(&ready, receivers)
            .when(&first_of(&root_checked, &readies_to_send_ready))?;

        let indices = receivers_to_indices;
        let shards_to_finalize =
            compute_mapping_provable("shards_to_finalize", &echoes_to_finalize, move |_id, values| {
                check_shards(&indices, values)
            });
        let shards_to_finalize = collect(&shards_to_finalize, &sender_group);

        let sender = build_data.sender.clone();
        compute_scalar_opaque("output", &shards_to_finalize, move |shards| {
            let checked = shards
                .get(&sender)
                .ok_or_else(|| RuntimeError::new("The shards from the sender are expected to be present"))?;
            let value = sharding::assemble::<SP::WireFormat, T>(checked.scheme, checked.shards.iter())?;
            Ok(Some(value))
        })
        // Deliver once 2f+1 readies are received (and the N-2f echoes needed to decode are available).
        .when(&readies_to_finalize)?
        .when(&ready_sent)?
        .when(&echo_sent)?
    } else {
        compute_scalar_public("output", (), |()| Ok(None)).weaken_to::<Opq>()
    };

    match shards_sent {
        Some(shards_sent) => output.when(&shards_sent),
        None => Ok(output),
    }
}
