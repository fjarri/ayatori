//! Building rulesets from typed graphs, and driving them by hand.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::unwrap_used,
    reason = "test code"
)]

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};

use rand_chacha::ChaCha8Rng;

use super::{Action, OnError, Ruleset, RulesetStateChange};
use crate::{
    dev::{BinaryFormat, TestSessionParams, TestVerifier},
    entities::{MappingTag, MaybeAttributableError, ScalarTag, SenderError, ThresholdGroup},
    typed_graph::{
        Either, NodeRef, Scalar, broadcast_message, collect, collect_into, compute_fork_public,
        compute_mapping_attributable, compute_mapping_provable, compute_mapping_public, compute_scalar_opaque,
        compute_scalar_public, direct_message, forwarded_message, merge, public_input, secret_input, secret_rng,
    },
};

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

fn ids(ids: &[u8]) -> BTreeSet<TestVerifier> {
    ids.iter().copied().map(TestVerifier::new).collect()
}

fn erased<C: crate::typed_graph::Class, T>(node: &crate::typed_graph::Node<C, Scalar<SP, T>>) -> NodeRef<SP> {
    node.node.node.clone()
}

fn ruleset_error(root: &NodeRef<SP>) -> String {
    format!("{}", Ruleset::new(root).unwrap_err())
}

/// Pops all the currently available actions.
fn pop_all(ruleset: &mut Ruleset<SP>) -> Vec<Action<SP>> {
    let mut actions = Vec::new();
    while let Some(action) = ruleset.pop_action() {
        actions.push(action);
    }
    actions
}

/// A short description of an action, to compare against.
fn describe(action: &Action<SP>) -> String {
    match action {
        Action::ComputeScalar(action) => format!("compute {}", action.store_in),
        Action::ForkOutput(action) => format!("fork-output {}", action.store_in),
        Action::ComputeMappingElement(action) => format!("compute {}[{:?}]", action.store_in, action.index),
        Action::ComputeSerializeAndSignScalar(action) => format!("sign {}", action.store_in),
        Action::ComputeSerializeAndSignElement(action) => format!("sign {}[{:?}]", action.store_in, action.index),
        Action::ComputeDeserializeElement(action) => format!("deserialize {}[{:?}]", action.store_in, action.index),
        Action::SendBC(action) => format!("send {}", action.store_in),
        Action::SendDM(action) => format!("send {}[{:?}]", action.store_in, action.destination),
        Action::Collect(action) => format!("collect {}", action.store_in),
        Action::MergeScalar(action) => format!("merge {}", action.store_in),
    }
}

fn describe_all(actions: &[Action<SP>]) -> Vec<String> {
    actions.iter().map(describe).collect()
}

/// A round: everyone broadcasts `x + 1` and sends `x + id` to everyone directly; the result is the sum
/// of everything received.
fn one_round(my_id: u8, all: &[u8]) -> NodeRef<SP> {
    let all = ids(all);
    let others = all
        .iter()
        .filter(|id| **id != TestVerifier::new(my_id))
        .copied()
        .collect();
    let group = ThresholdGroup::new(&others);

    let x = public_input::<SP, u64>("x", 0);
    let y = compute_scalar_public("y", &x, |x| Ok(x + 1));
    let z = compute_mapping_public("z", &x, |id, x| Ok(x + u64::from(id.id())));

    let (bc_out, bc_in) = broadcast_message::<SP, u64>("bc");
    let (dm_out, dm_in) = direct_message::<SP, u64>("dm");
    let bc_sent = bc_out.send(&y, &others);
    let dm_sent = dm_out.send(&z, &others);

    let bc = collect(&bc_in.receive(), &group);
    let dm = collect(&dm_in.receive(), &group);

    let result = compute_scalar_opaque("result", (&bc, &dm), |(bc, dm)| {
        Ok(bc.values().sum::<u64>() + dm.values().sum::<u64>())
    })
    .when(&bc_sent)
    .unwrap()
    .when(&dm_sent)
    .unwrap();
    erased(&result)
}

#[test]
fn one_round_ruleset() {
    let root = one_round(1, &[1, 2, 3]);
    let mut ruleset = Ruleset::new(&root).unwrap();

    // Inputs
    assert!(ruleset.secret_inputs().is_empty());
    let public_values = ruleset.public_values();
    assert_eq!(public_values.len(), 1);
    let x_slot = public_values[0].0.clone();
    assert_eq!(x_slot.to_string(), "arg(x)");
    assert!(ruleset.rng_slot().is_none());
    assert_eq!(ruleset.output_tag().to_string(), "result");

    // Nothing is available before the input is set.
    assert!(pop_all(&mut ruleset).is_empty());

    assert!(matches!(
        ruleset.update_with_scalar_ready(&x_slot),
        RulesetStateChange::NotChanged
    ));
    let actions = pop_all(&mut ruleset);
    assert_eq!(
        describe_all(&actions),
        [
            "compute y",
            // Only the entries for the direct message destinations
            "compute z[TestVerifier(2)]",
            "compute z[TestVerifier(3)]",
        ]
    );

    // `y` is ready: it can be signed, then sent.
    let Action::ComputeScalar(y) = &actions[0] else {
        unreachable!()
    };
    let _ = ruleset.update_with_scalar_ready(&y.store_in.clone().into());
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["sign signed-bc-local(bc)"]);
    let Action::ComputeSerializeAndSignScalar(signed) = &actions[0] else {
        unreachable!()
    };
    let _ = ruleset.update_with_scalar_ready(&signed.store_in.clone().into());
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["send sent-bc(bc)"]);
    let Action::SendBC(send) = &actions[0] else {
        unreachable!()
    };
    assert_eq!(send.destinations, ids(&[2, 3]));
    let _ = ruleset.update_with_scalar_ready(&send.store_in.clone().into());

    // The entries of `z` are signed and sent one by one.
    let z = MappingTag::from(crate::entities::ComputedMappingTag::from_full_name(
        crate::entities::FullName::new("z"),
    ));
    ruleset.update_with_element_ready(&z, &TestVerifier::new(2));
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["sign signed-dm-local(dm)[TestVerifier(2)]"]);
    let Action::ComputeSerializeAndSignElement(signed) = &actions[0] else {
        unreachable!()
    };
    ruleset.update_with_element_ready(&signed.store_in.clone().into(), &TestVerifier::new(2));
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["send sent-dm(dm)[TestVerifier(2)]"]);
    let Action::SendDM(sent_dm) = &actions[0] else {
        unreachable!()
    };
    let sent_dm_tag = MappingTag::from(sent_dm.store_in.clone());
    ruleset.update_with_element_ready(&sent_dm_tag, &TestVerifier::new(2));
    // Not all the direct messages are sent yet.
    assert!(pop_all(&mut ruleset).is_empty());

    ruleset.update_with_element_ready(&z, &TestVerifier::new(3));
    let signed = pop_all(&mut ruleset);
    assert_eq!(describe_all(&signed), ["sign signed-dm-local(dm)[TestVerifier(3)]"]);
    let Action::ComputeSerializeAndSignElement(signed) = &signed[0] else {
        unreachable!()
    };
    ruleset.update_with_element_ready(&signed.store_in.clone().into(), &TestVerifier::new(3));
    assert_eq!(
        describe_all(&pop_all(&mut ruleset)),
        ["send sent-dm(dm)[TestVerifier(3)]"]
    );
    ruleset.update_with_element_ready(&sent_dm_tag, &TestVerifier::new(3));
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["collect sent-all(dm)"]);
    let Action::Collect(sent_all) = &actions[0] else {
        unreachable!()
    };
    let _ = ruleset.update_with_scalar_ready(&sent_all.store_in);

    // Receiving: the signed values are put in storage by the session, then deserialized.
    let mut collects = Vec::new();
    for (label, is_direct) in [("bc", false), ("dm", true)] {
        let remote = crate::entities::RemoteSignedTag::from_full_name(crate::entities::FullName::new(label));
        for id in [2, 3] {
            ruleset.update_with_element_ready(&remote.clone().into(), &TestVerifier::new(id));
            // A collect becomes available as soon as all the entries of its argument are ready.
            let (new_collects, actions): (Vec<_>, Vec<_>) = pop_all(&mut ruleset)
                .into_iter()
                .partition(|action| matches!(action, Action::Collect(_)));
            collects.extend(new_collects);
            assert_eq!(
                describe_all(&actions),
                [format!("deserialize received({label})[TestVerifier({id})]")]
            );
            let Action::ComputeDeserializeElement(action) = &actions[0] else {
                unreachable!()
            };
            assert_eq!(action.is_direct, is_direct);
            assert_eq!(action.expected_senders, ids(&[2, 3]));
            assert!(matches!(&action.on_error, OnError::CollectEvidence(labels)
                if labels.iter().map(ToString::to_string).collect::<Vec<_>>() == [label]));
            ruleset.update_with_element_ready(&action.store_in.clone().into(), &TestVerifier::new(id));
        }
    }

    collects.extend(pop_all(&mut ruleset));
    assert_eq!(
        describe_all(&collects),
        ["collect collected(received(bc))", "collect collected(received(dm))"]
    );
    for action in &collects {
        let Action::Collect(action) = action else {
            unreachable!()
        };
        assert_eq!(action.sources, ids(&[2, 3]));
        let _ = ruleset.update_with_scalar_ready(&action.store_in);
    }

    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["compute result"]);
    let Action::ComputeScalar(result) = &actions[0] else {
        unreachable!()
    };
    assert!(matches!(
        ruleset.update_with_scalar_ready(&result.store_in.clone().into()),
        RulesetStateChange::ReachedOutput
    ));
}

#[test]
fn banned_party_makes_collect_impossible() {
    let root = one_round(1, &[1, 2, 3]);
    let mut ruleset = Ruleset::new(&root).unwrap();
    let RulesetStateChange::ImpossibleToCollect(tags) = ruleset.update_with_banned_party(&TestVerifier::new(2)) else {
        panic!("expected some collects to become impossible")
    };
    // Both receives need all the other parties; `sent-all` needs all the destinations.
    assert_eq!(tags.len(), 3);
}

#[test]
fn groups_propagate_through_mappings() {
    let x = public_input::<SP, u64>("x", 0);
    let z = compute_mapping_public("z", &x, |_id, x| Ok(*x));
    let w = compute_mapping_public("w", &z, |_id, z| Ok(*z));
    let (dm_out, _dm_in) = direct_message::<SP, u64>("dm");
    let sent = dm_out.send(&w, &ids(&[1, 2]));
    let c = collect(&z, &ThresholdGroup::new(&ids(&[2, 3])));
    let result = compute_scalar_public("result", &c, |c| Ok(c.len()))
        .when(&sent)
        .unwrap();

    let mut ruleset = Ruleset::new(&erased(&result)).unwrap();
    let x_slot = ruleset.public_values()[0].0.clone();
    let _ = ruleset.update_with_scalar_ready(&x_slot);
    // `z` is needed for 1 and 2 (through `w`) and 2 and 3 (through `collect`).
    assert_eq!(
        describe_all(&pop_all(&mut ruleset)),
        [
            "compute z[TestVerifier(1)]",
            "compute z[TestVerifier(2)]",
            "compute z[TestVerifier(3)]"
        ]
    );
}

#[test]
fn fork_and_merge() {
    let x = public_input::<SP, u64>("x", 0);
    let (left, right) = compute_fork_public(["f", "l", "r"], &x, |x| {
        Ok(if *x > 0 { Either::Left(*x) } else { Either::Right(0u64) })
    })
    .outputs();
    let l2 = compute_scalar_public("l2", &left, |l| Ok(*l));
    let m = merge(&l2, &right).unwrap();

    let mut ruleset = Ruleset::new(&erased(&m)).unwrap();
    assert_eq!(ruleset.output_tag().to_string(), "merged(l2-or-r)");
    let x_slot = ruleset.public_values()[0].0.clone();
    let _ = ruleset.update_with_scalar_ready(&x_slot);
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["compute f"]);
    let Action::ComputeScalar(fork) = &actions[0] else {
        unreachable!()
    };
    let _ = ruleset.update_with_scalar_ready(&fork.store_in.clone().into());
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["fork-output l", "fork-output r"]);

    // Say the fork returned the right side: only `r` gets a value, and the merge happens.
    let Action::ForkOutput(right) = &actions[1] else {
        unreachable!()
    };
    let _ = ruleset.update_with_scalar_ready(&right.store_in.clone().into());
    let actions = pop_all(&mut ruleset);
    assert_eq!(describe_all(&actions), ["merge merged(l2-or-r)"]);
}

#[test]
fn mapping_on_error() {
    let (_out, x_in) = broadcast_message::<SP, u64>("x");
    let (_out, y_in) = direct_message::<SP, u64>("y");
    let x = x_in.receive();
    let y = y_in.receive();
    let p = compute_mapping_provable("p", (&x, &y), |_id, (x, y)| {
        if x == y {
            Ok(*x)
        } else {
            Err(MaybeAttributableError::Attributable(SenderError::new("mismatch")))
        }
    });
    let s = secret_input::<SP, u64>("s");
    let a = compute_mapping_attributable("a", (&p, &s), |_id, (p, s)| {
        if p == s {
            Ok(*p)
        } else {
            Err(MaybeAttributableError::Attributable(SenderError::new("mismatch")))
        }
    });
    let group = ThresholdGroup::new(&ids(&[1]));
    let c = collect(&a, &group);

    let mut ruleset = Ruleset::new(&erased(&c)).unwrap();
    assert!(ruleset.secret_inputs().contains_key("s"));

    for (label, id) in [("x", 1), ("y", 1)] {
        let remote = crate::entities::RemoteSignedTag::from_full_name(crate::entities::FullName::new(label));
        ruleset.update_with_element_ready(&remote.into(), &TestVerifier::new(id));
        let actions = pop_all(&mut ruleset);
        let Action::ComputeDeserializeElement(action) = &actions[0] else {
            unreachable!()
        };
        ruleset.update_with_element_ready(&action.store_in.clone().into(), &TestVerifier::new(id));
    }
    let actions = pop_all(&mut ruleset);
    let Action::ComputeMappingElement(p) = &actions[0] else {
        unreachable!()
    };
    assert!(matches!(&p.on_error, OnError::CollectEvidence(labels)
        if labels.iter().map(ToString::to_string).collect::<Vec<_>>() == ["x", "y"]));

    let s_slot = ScalarTag::from(ruleset.secret_inputs()["s"].clone());
    let _ = ruleset.update_with_scalar_ready(&s_slot);
    ruleset.update_with_element_ready(&p.store_in.clone().into(), &TestVerifier::new(1));
    let actions = pop_all(&mut ruleset);
    let Action::ComputeMappingElement(a) = &actions[0] else {
        unreachable!()
    };
    assert!(matches!(a.on_error, OnError::Escalate));
}

#[test]
fn rng_slot() {
    let rng = secret_rng::<SP>();
    let r = compute_scalar_opaque("r", &rng, |_rng| Ok(1u64));
    let ruleset = Ruleset::new(&erased(&r)).unwrap();
    assert!(ruleset.secret_inputs().is_empty());
    assert!(ruleset.public_values().is_empty());
    assert_eq!(ruleset.rng_slot().unwrap().to_string(), "arg(rng)");
}

#[test]
fn repeated_secret_input_leaves_are_allowed() {
    let x1 = secret_input::<SP, u64>("x");
    let x2 = secret_input::<SP, u64>("x");
    let y = compute_scalar_opaque("y", (&x1, &x2), |(a, b)| Ok(a + b));
    let ruleset = Ruleset::new(&erased(&y)).unwrap();
    assert_eq!(ruleset.secret_inputs().len(), 1);

    // Public inputs carry their values, so repeating them could be ambiguous.
    let x1 = public_input::<SP, u64>("x", 0);
    let x2 = public_input::<SP, u64>("x", 1);
    let y = compute_scalar_public("y", (&x1, &x2), |(a, b)| Ok(a + b));
    assert!(ruleset_error(&erased(&y)).contains("arg(x)"));

    // And the same name cannot be used for different kinds of inputs.
    let x1 = public_input::<SP, u64>("x", 0);
    let x2 = secret_input::<SP, u64>("x");
    let y = compute_scalar_opaque("y", (&x1, &x2), |(a, b)| Ok(a + b));
    assert!(ruleset_error(&erased(&y)).contains("arg(x)"));
}

#[test]
fn duplicate_slot_names() {
    let x = public_input::<SP, u64>("x", 0);
    let a = compute_scalar_public("a", &x, |x| Ok(*x));
    let b = compute_scalar_public("a", &x, |x| Ok(*x + 1));
    let y = compute_scalar_public("y", (&a, &b), |(a, b)| Ok(a + b));
    assert!(ruleset_error(&erased(&y)).contains("storage slot `a`"));

    // The same mapping collected twice without a disambiguator
    let m = compute_mapping_public("m", &x, |_id, x| Ok(*x));
    let group = ThresholdGroup::new(&ids(&[1]));
    let c1 = collect(&m, &group);
    let c2 = collect(&m, &group);
    let y = compute_scalar_public("y", (&c1, &c2), |(a, b)| Ok(a.len() + b.len()));
    assert!(ruleset_error(&erased(&y)).contains("collected(m)"));

    // ... and with one
    let c1 = collect(&m, &group);
    let c2 = collect_into("d", &m, &group);
    let y = compute_scalar_public("y", (&c1, &c2), |(a, b)| Ok(a.len() + b.len()));
    assert!(Ruleset::new(&erased(&y)).is_ok());
}

#[test]
fn duplicate_message_labels() {
    // A broadcast and a direct message with the same label: different slots, but the same message label.
    let x = public_input::<SP, u64>("x", 0);
    let m = compute_mapping_public("m", &x, |_id, x| Ok(*x));
    let (bc_out, _bc_in) = broadcast_message::<SP, u64>("msg");
    let (dm_out, _dm_in) = direct_message::<SP, u64>("msg");
    let bc = bc_out.send(&x, &ids(&[1]));
    let dm = dm_out.send(&m, &ids(&[1]));
    let y = compute_scalar_public("y", (), |()| Ok(1u64))
        .when(&bc)
        .unwrap()
        .when(&dm)
        .unwrap();
    assert!(ruleset_error(&erased(&y)).contains("label `msg`"));
}

#[test]
fn unsatisfiable_node() {
    let x = public_input::<SP, u64>("x", 0);
    let (left, right) = compute_fork_public(["f", "l", "r"], &x, |x| {
        Ok(if *x > 0 { Either::Left(*x) } else { Either::Right(0u64) })
    })
    .outputs();
    let y = compute_scalar_public("y", (&left, &right), |(l, r)| Ok(l + r));
    assert!(ruleset_error(&erased(&y)).contains("Node `y` can never be computed"));
}

#[test]
fn forwarding_is_not_supported_yet() {
    let (_out, x_in) = direct_message::<SP, u64>("x");
    let fwd = x_in.receive_forwardable();
    let group = ThresholdGroup::new(&ids(&[1]));
    let c = collect(&fwd.unpack(), &group);
    assert!(ruleset_error(&erased(&c)).contains("forwarding is not supported"));

    let (_out, f_in) = forwarded_message::<SP, u64>("f");
    let m = f_in.receive("x", &ids(&[1]), &group);
    let c = collect(&m, &group);
    assert!(ruleset_error(&erased(&c)).contains("forwarding is not supported"));
}

#[test]
fn output_must_be_scalar() {
    let x = public_input::<SP, u64>("x", 0);
    let (out, _in) = broadcast_message::<SP, u64>("x");
    let sent = out.send(&x, &ids(&[1]));
    assert!(
        Ruleset::new(&sent.node.node)
            .unwrap_err()
            .to_string()
            .contains("must be a scalar")
    );
}
