//! Runtime checks of node construction.

use alloc::collections::BTreeSet;

use rand_chacha::ChaCha8Rng;

use super::{
    Either, ForkOutputs, Pub, broadcast_message, collect, collect_into, compute_fork_public, compute_mapping_public,
    compute_scalar_public, direct_message, merge, merge_sent, public_input,
};
use crate::{
    dev::{BinaryFormat, TestSessionParams},
    entities::ThresholdGroup,
};

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

#[test]
fn when_on_fresh_node() {
    let x = public_input::<SP, u64>("x", 0);
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    assert!(y.when(&x).is_ok());
}

#[test]
fn when_on_used_node() {
    let x = public_input::<SP, u64>("x", 0);
    let d = public_input::<SP, u64>("d", 0);
    let _y = compute_scalar_public("y", &x, |x| Ok(*x));
    let error = x.when(&d).unwrap_err();
    assert!(alloc::format!("{error}").contains("already used"));
}

#[test]
fn when_on_node_used_as_dependency() {
    let x = public_input::<SP, u64>("x", 0);
    let d = public_input::<SP, u64>("d", 0);
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    let _y = y.when(&x).unwrap();
    assert!(x.when(&d).is_err());
}

#[test]
fn when_on_mapping_and_sent() {
    let all_parties = BTreeSet::new();
    let d = public_input::<SP, u64>("d", 0);
    let m = compute_mapping_public("m", (), |_id, ()| Ok(1u64));
    assert!(m.when(&d).is_ok());

    let (out, _in) = broadcast_message::<SP, u64>("x");
    let sent = out.send(&d, &all_parties);
    let e = public_input::<SP, u64>("e", 0);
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
    use super::graph::{Label, NodeKind, NodeRef};

    let m = compute_mapping_public::<SP, _, _, _>("m", (), |_id, ()| Ok(1u64));
    let _ = NodeRef::new(
        "c",
        NodeKind::SendBroadcast {
            label: Label::new::<u64>("c"),
            arg: m.node.node,
            destinations: BTreeSet::new(),
        },
    );
}

fn fork_public(name: &str) -> ForkOutputs<Pub, SP, u64, u64> {
    let x = public_input::<SP, u64>(name, 0);
    compute_fork_public([name, "left", "right"], &x, |x| {
        Ok(if *x > 0 { Either::Left(*x) } else { Either::Right(0) })
    })
    .outputs()
}

#[test]
fn merge_fork_outputs() {
    let (left, right) = fork_public("f");
    assert!(merge(&left, &right).is_ok());
    // Either orientation works.
    let (left, right) = fork_public("f");
    assert!(merge(&right, &left).is_ok());
}

#[test]
fn merge_downstream_of_fork_outputs() {
    let (left, right) = fork_public("f");
    let l = compute_scalar_public("l", &left, |x| Ok(*x));
    let r = compute_scalar_public("r", (&right, &l), |(x, _l)| Ok(*x));
    // `r` requires both outputs (it can never be computed), but `l` and `r` are still exclusive.
    assert!(merge(&l, &r).is_ok());
}

#[test]
fn merge_through_dependency() {
    let (left, right) = fork_public("f");
    let r = compute_scalar_public("r", (), |()| Ok(1u64)).when(&right).unwrap();
    assert!(merge(&left, &r).is_ok());
}

#[test]
fn merge_unrelated_is_rejected() {
    let a = public_input::<SP, u64>("a", 0);
    let b = public_input::<SP, u64>("b", 0);
    let error = merge(&a, &b).unwrap_err();
    assert!(alloc::format!("{error}").contains("not mutually exclusive"));
}

#[test]
fn merge_same_side_is_rejected() {
    let (left, _right) = fork_public("f");
    let l1 = compute_scalar_public("l1", &left, |x| Ok(*x));
    let l2 = compute_scalar_public("l2", &left, |x| Ok(*x));
    assert!(merge(&l1, &l2).is_err());
}

#[test]
fn merge_after_merge_is_rejected() {
    // `after` depends on the left output only through a merge, so it can be computed when the right output is created.
    let (left, right) = fork_public("f");
    let merged = merge(&left, &right).unwrap();
    let after = compute_scalar_public("after", &merged, |_| Ok(1u64));
    let other = compute_scalar_public("other", &right, |x| Ok(*x));
    assert!(merge(&after, &other).is_err());
}

#[test]
fn merge_nested_forks() {
    let (left, right) = fork_public("f");
    let (rl, rr) =
        compute_fork_public(["g", "g-left", "g-right"], &right, |x| Ok(Either::<u64, u64>::Left(*x))).outputs();
    // The inner fork separates its outputs, the outer fork separates its left output from both inner ones.
    assert!(merge(&rl, &rr).is_ok());
    assert!(merge(&left, &rl).is_ok());
    let inner = merge(&rl, &rr).unwrap();
    let outer = merge(&left, &inner);
    assert!(outer.is_ok());
}

#[test]
fn merge_sent_nodes() {
    let all_parties = BTreeSet::new();
    let (left, right) = fork_public("f");
    let (l_out, _l_in) = broadcast_message::<SP, u64>("l");
    let (r_out, _r_in) = broadcast_message::<SP, u64>("r");
    let l_sent = l_out.send(&left, &all_parties);
    let r_sent = r_out.send(&right, &all_parties);
    assert!(merge_sent(&l_sent, &r_sent).is_ok());
}

#[test]
fn fork_dependency_guards_both_outputs() {
    // A fork that depends on the left output of another fork: both its outputs are exclusive
    // with the other fork's right output.
    let (left, right) = fork_public("f");
    let x = public_input::<SP, u64>("x", 0);
    let (gl, gr) = compute_fork_public(["g", "g-left", "g-right"], &x, |x| Ok(Either::<u64, u64>::Left(*x)))
        .when(&left)
        .unwrap()
        .outputs();
    assert!(merge(&gl, &right).is_ok());
    assert!(merge(&gr, &right).is_ok());
}

#[test]
fn traversal_order() {
    use super::{Edges, leaves_first, roots_first};

    // A diamond with a dependency: `d = f(b, c)` when `e`, `b = f(a)`, `c = f(a)`.
    let node_a = public_input::<SP, u64>("a", 0);
    let node_e = public_input::<SP, u64>("e", 0);
    let node_b = compute_scalar_public("b", &node_a, |a| Ok(*a));
    let node_c = compute_scalar_public("c", &node_a, |a| Ok(*a));
    let node_d = compute_scalar_public("d", (&node_b, &node_c), |(b, c)| Ok(b.wrapping_add(*c)))
        .when(&node_e)
        .unwrap();
    let root = node_d.node.node;

    let names = |nodes: alloc::vec::Vec<super::NodeRef<SP>>| {
        nodes
            .iter()
            .map(|node| node.node().name.clone())
            .collect::<alloc::vec::Vec<_>>()
    };
    // Every node is listed once, after its arguments and dependencies.
    assert_eq!(names(leaves_first(&root, Edges::All)), ["a", "b", "c", "e", "d"]);
    assert_eq!(names(roots_first(&root, Edges::All)), ["d", "e", "c", "b", "a"]);
    // Dependencies are not followed.
    assert_eq!(names(leaves_first(&root, Edges::ArgsOnly)), ["a", "b", "c", "d"]);
}
