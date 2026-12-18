//! Runtime checks of node construction.

use alloc::collections::BTreeSet;

use ayatori::{
    dev::{BinaryFormat, TestSessionParams},
    protocol_author_api::ThresholdGroup,
};
use rand_chacha::ChaCha8Rng;

use crate::{
    broadcast_message, collect, collect_into, compute_mapping_public, compute_scalar_public, direct_message,
    public_input,
};

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

#[test]
fn when_on_fresh_node() {
    let x = public_input::<SP, u64>("x");
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    assert!(y.when(&x).is_ok());
}

#[test]
fn when_on_used_node() {
    let x = public_input::<SP, u64>("x");
    let d = public_input::<SP, u64>("d");
    let _y = compute_scalar_public("y", &x, |x| Ok(*x));
    let error = x.when(&d).unwrap_err();
    assert!(alloc::format!("{error}").contains("already used"));
}

#[test]
fn when_on_node_used_as_dependency() {
    let x = public_input::<SP, u64>("x");
    let d = public_input::<SP, u64>("d");
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    let _y = y.when(&x).unwrap();
    assert!(x.when(&d).is_err());
}

#[test]
fn when_on_mapping_and_sent() {
    let all_parties = BTreeSet::new();
    let d = public_input::<SP, u64>("d");
    let m = compute_mapping_public("m", (), |_id, ()| Ok(1u64));
    assert!(m.when(&d).is_ok());

    let (out, _in) = broadcast_message::<SP, u64>("x");
    let sent = out.send(&d, &all_parties);
    let e = public_input::<SP, u64>("e");
    let sent = sent.when(&e).unwrap();
    // A `sent` node used as a dependency cannot get more dependencies.
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    let _y = y.when(&sent).unwrap();
    assert!(sent.when(&e).is_err());
}

#[test]
fn unpack_returns_the_same_node() {
    let (_out, x_in) = direct_message::<SP, u64>("x");
    let fwd = x_in.receive_forwardable();
    let a = fwd.unpack();
    let b = fwd.unpack();
    assert_eq!(a.node.node.id(), b.node.node.id());
    assert_eq!(a.node.node.node().name, "received|x");
    assert_eq!(fwd.node.node.node().name, "signed-remote|x");
}

#[test]
fn collected_slot_names() {
    let all_parties = BTreeSet::new();
    let group = ThresholdGroup::new(&all_parties);
    let (_out, x_in) = broadcast_message::<SP, u64>("x");
    let x = x_in.receive();
    let a = collect(&x, &group);
    let b = collect_into("d", &x, &group);
    assert_eq!(a.node.node.node().name, "collected|received|x");
    assert_eq!(b.node.node.node().name, "collected|received|x(d)");
}

#[test]
#[should_panic(expected = "arguments of unexpected shapes")]
fn wrong_argument_shape_is_caught() {
    use crate::nodes::{NodeKind, NodeRef};

    let m = compute_mapping_public::<SP, _, _, _>("m", (), |_id, ()| Ok(1u64));
    let _ = NodeRef::new(
        "c",
        NodeKind::SendBroadcast {
            label: crate::nodes::Label::new::<u64>("c"),
            arg: m.node.node,
            destinations: BTreeSet::new(),
        },
    );
}
