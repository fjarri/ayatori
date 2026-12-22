//! Message channels: sending, receiving and forwarding.
//!
//! A channel is created for a label `L` and a value type `T`, and is split into two halves, one for sending
//! and one for receiving. Each half can only be used once (enforced by taking `self`),
//! so a label produces at most one set of send slots and one set of receive slots.
//!
//! Classes (following the formalism):
//!
//! - sending a node of class `C` gives a `sent` node of class `fail(C)` (see [`Fail`]);
//! - all receive nodes are `prov`.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
};
use core::marker::PhantomData;

use derive_where::derive_where;
use serde::{Deserialize, Serialize};

use super::{
    classes::{Fail, Prov},
    entities::{Erasable, PartyGroup, SessionParameters, SignedValue},
    graph::{Label, NodeKind, NodeRef},
    nodes::{Forwardable, Mapping, Node, Scalar, Sent},
    values::Collection,
};

/// A type that can be sent in a message.
pub trait MessageValue: Erasable + Serialize + for<'de> Deserialize<'de> {}

impl<T: Erasable + Serialize + for<'de> Deserialize<'de>> MessageValue for T {}

// ---------------------------------------------------------------------------------------------------------------------
// Broadcasts
// ---------------------------------------------------------------------------------------------------------------------

/// Creates the two halves of a broadcast message channel with the label `label`.
#[must_use]
pub fn broadcast_message<SP: SessionParameters, T: MessageValue>(
    label: &str,
) -> (BroadcastMessageOut<SP, T>, BroadcastMessageIn<SP, T>) {
    (
        BroadcastMessageOut {
            label: Label::new::<T>(label),
            phantom: PhantomData,
        },
        BroadcastMessageIn {
            label: Label::new::<T>(label),
            phantom: PhantomData,
        },
    )
}

/// The sending half of a broadcast message channel.
#[derive_where(Debug)]
pub struct BroadcastMessageOut<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> BroadcastMessageOut<SP, T> {
    /// `send-broadcast-message(L, s, P) -> sent`: sends the same value to every party in `destinations`.
    #[must_use]
    pub fn send<C: Fail>(
        self,
        value: &Node<C, Scalar<SP, T>>,
        destinations: &BTreeSet<SP::Verifier>,
    ) -> Node<C::Output, Sent<SP>> {
        Node::new(Sent::new(
            format!("sent-bc|{}", self.label),
            NodeKind::SendBroadcast {
                label: self.label,
                arg: value.node.node.clone(),
                destinations: destinations.clone(),
            },
        ))
    }
}

/// The receiving half of a broadcast message channel.
#[derive_where(Debug)]
pub struct BroadcastMessageIn<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> BroadcastMessageIn<SP, T> {
    /// `receive-broadcast-message(L) -> m`: the entry `id` is the value broadcasted by `id`.
    ///
    /// The set of expected senders is determined by the sinks downstream.
    #[must_use]
    pub fn receive(self) -> Node<Prov, Mapping<SP, T>> {
        Node::new(Mapping::new(
            format!("received|{}", self.label),
            NodeKind::ReceiveBroadcast { label: self.label },
        ))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Direct messages
// ---------------------------------------------------------------------------------------------------------------------

/// Creates the two halves of a direct message channel with the label `label`.
#[must_use]
pub fn direct_message<SP: SessionParameters, T: MessageValue>(
    label: &str,
) -> (DirectMessageOut<SP, T>, DirectMessageIn<SP, T>) {
    (
        DirectMessageOut {
            label: Label::new::<T>(label),
            phantom: PhantomData,
        },
        DirectMessageIn {
            label: Label::new::<T>(label),
            phantom: PhantomData,
        },
    )
}

/// The sending half of a direct message channel.
#[derive_where(Debug)]
pub struct DirectMessageOut<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> DirectMessageOut<SP, T> {
    /// `send-direct-message(L, m, P) -> sent`: sends the entry `values[id]` to every party `id` in `destinations`.
    ///
    /// The result is available when the messages to all of `destinations` are sent.
    #[must_use]
    pub fn send<C: Fail>(
        self,
        values: &Node<C, Mapping<SP, T>>,
        destinations: &BTreeSet<SP::Verifier>,
    ) -> Node<C::Output, Sent<SP>> {
        Node::new(Sent::new(
            format!("sent-all|{}", self.label),
            NodeKind::SendDirect {
                label: self.label,
                arg: values.node.node.clone(),
                destinations: destinations.clone(),
            },
        ))
    }
}

/// The receiving half of a direct message channel.
#[derive_where(Debug)]
pub struct DirectMessageIn<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> DirectMessageIn<SP, T> {
    /// `receive-direct-message(L) -> m`: the entry `id` is the value `id` sent to us.
    ///
    /// The set of expected senders is determined by the sinks downstream.
    #[must_use]
    pub fn receive(self) -> Node<Prov, Mapping<SP, T>> {
        Node::new(Mapping::new(
            format!("received|{}", self.label),
            NodeKind::ReceiveDirect { label: self.label },
        ))
    }

    /// `receive-forwardable(L) -> fwd`: receives the messages, keeping them in a form that can be forwarded
    /// to other parties with [`ForwardedMessageOut::send`].
    ///
    /// The values can be accessed with [`Node::unpack`].
    #[must_use]
    pub fn receive_forwardable(self) -> Node<Prov, Forwardable<SP, T>> {
        Node::new(Forwardable::new(self.label))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Forwarding
// ---------------------------------------------------------------------------------------------------------------------

impl<SP: SessionParameters, T: MessageValue> Node<Prov, Forwardable<SP, T>> {
    /// `unpack-forwardable(fwd) -> m`: the received values, same as what [`DirectMessageIn::receive`]
    /// would have returned.
    ///
    /// Can be called several times, returning the same node.
    #[must_use]
    pub fn unpack(&self) -> Node<Prov, Mapping<SP, T>> {
        Node::new(Mapping::from_node(self.node.unpacked.clone()))
    }
}

/// The type of the payload of a forwarded message: the original signed values, keyed by the original sender.
type ForwardedPayload<SP> = BTreeMap<<SP as SessionParameters>::Verifier, SignedValue<SP>>;

/// Creates the two halves of a channel for forwarded messages with the label `label`,
/// for the original messages with values of type `T`.
#[must_use]
pub fn forwarded_message<SP: SessionParameters, T: MessageValue>(
    label: &str,
) -> (ForwardedMessageOut<SP, T>, ForwardedMessageIn<SP, T>) {
    (
        ForwardedMessageOut {
            label: Label::new::<ForwardedPayload<SP>>(label),
            phantom: PhantomData,
        },
        ForwardedMessageIn {
            label: Label::new::<ForwardedPayload<SP>>(label),
            phantom: PhantomData,
        },
    )
}

/// The sending half of a channel for forwarded messages.
#[derive_where(Debug)]
pub struct ForwardedMessageOut<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> ForwardedMessageOut<SP, T> {
    /// `send-forwarded(L_forwarded, fwd, P_senders, P_destinations) -> sent`:
    /// once the messages from all of `senders` are received (and have passed the same checks
    /// as the ones [`Node::unpack`] performs), sends them to every party in `destinations`.
    #[must_use]
    pub fn send(
        self,
        forwardable: &Node<Prov, Forwardable<SP, T>>,
        senders: &BTreeSet<SP::Verifier>,
        destinations: &BTreeSet<SP::Verifier>,
    ) -> Node<Prov, Sent<SP>> {
        Node::new(Sent::new(
            format!("sent-bc|{}", self.label),
            NodeKind::SendForwarded {
                label: self.label,
                arg: forwardable.node.node.clone(),
                senders: senders.clone(),
                destinations: destinations.clone(),
            },
        ))
    }
}

/// The receiving half of a channel for forwarded messages.
#[derive_where(Debug)]
pub struct ForwardedMessageIn<SP: SessionParameters, T> {
    label: Label<SP>,
    phantom: PhantomData<fn() -> (SP, T)>,
}

impl<SP: SessionParameters, T: MessageValue> ForwardedMessageIn<SP, T> {
    /// The first part of `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`:
    /// receives the forwarded messages that were originally sent with the label `original_label`
    /// by the parties in `senders`.
    ///
    /// The returned object can be used to collect the forwarded messages from a quorum of forwarders
    /// (possibly several times, with different quorums).
    #[must_use]
    pub fn receive(self, original_label: &str, senders: &BTreeSet<SP::Verifier>) -> ForwardedMessages<SP, T> {
        let name = format!("verified-forward|{}", self.label);
        ForwardedMessages {
            node: NodeRef::new(
                name,
                NodeKind::ReceiveForwarded {
                    label: self.label,
                    original_label: Label::new::<T>(original_label),
                    senders: senders.clone(),
                },
            ),
            phantom: PhantomData,
        }
    }
}

/// Received forwarded messages, to be collected from a quorum of forwarders.
#[derive_where(Debug)]
pub struct ForwardedMessages<SP: SessionParameters, T> {
    node: NodeRef<SP>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP: SessionParameters, T: MessageValue> ForwardedMessages<SP, T> {
    /// The second part of `receive-forwarded(L_forwarded, L_original, P_senders, Q_forwarders) -> m`:
    /// waits until the forwarded messages are received from a quorum of `forwarders`.
    ///
    /// The result is keyed by the original sender; each value is a collection keyed by the original destination
    /// (the party that forwarded it to us). So `m[c].get(b)` is "what `c` sent to `b` with the original label,
    /// as reported by `b`".
    ///
    /// A failure of a provable mapping function of `m` for the entry `c` is provable,
    /// since all the values in `m[c]` are signed by `c`.
    #[must_use]
    pub fn collect(&self, forwarders: &impl PartyGroup<SP::Verifier>) -> Node<Prov, Mapping<SP, Collection<SP, T>>> {
        self.collect_impl(None, forwarders)
    }

    /// Same as [`collect`](Self::collect), but with a disambiguator added to the slot names.
    ///
    /// Use instead of [`collect`](Self::collect) when the same forwarded messages need to be collected more than once
    /// (e.g. with different quorums).
    #[must_use]
    pub fn collect_into(
        &self,
        disambiguator: &str,
        forwarders: &impl PartyGroup<SP::Verifier>,
    ) -> Node<Prov, Mapping<SP, Collection<SP, T>>> {
        self.collect_impl(Some(disambiguator), forwarders)
    }

    fn collect_impl(
        &self,
        disambiguator: Option<&str>,
        forwarders: &impl PartyGroup<SP::Verifier>,
    ) -> Node<Prov, Mapping<SP, Collection<SP, T>>> {
        let label = match &self.node.node().kind {
            NodeKind::ReceiveForwarded { label, .. } => format!("{label}"),
            _ => String::new(),
        };
        let name = disambiguator.map_or_else(
            || format!("received-forward|{label}"),
            |disambiguator| format!("received-forward|{label}({disambiguator})"),
        );
        Node::new(Mapping::new(
            name,
            NodeKind::CollectForwarded {
                arg: self.node.clone(),
                disambiguator: disambiguator.map(String::from),
                forwarders: forwarders.clone_box(),
                make: Collection::<SP, T>::make_value,
            },
        ))
    }
}
