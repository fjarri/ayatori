#![expect(clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "test code")]

use alloc::{collections::BTreeSet, vec::Vec};

use rand_chacha::ChaCha8Rng;

use ayatori::{
    dev::{
        BinaryFormat, BlockMessagesRule, Replacement, RunSyncConfig, TestSessionParams, TestSigner, TestVerifier,
        run_sessions_sync,
    },
    protocol_author_api::{
        BuildContext, EvidenceVerdict, FullName, Node, Opq, Protocol, RuntimeError, Scalar, SecretInputs,
        compute_scalar_opaque, secret_input, with_prefix,
    },
    protocol_user_api::{Session, SessionId, SessionOutcome, SessionReport},
    signature::{Keypair, rand_core::SeedableRng},
};

use crate::{
    BuildData, reliable_broadcast,
    sharding::{FullShardSet, Scheme, ShardKind},
};

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;
type Value = u64;

/// The reliable broadcast of a `u64` as a standalone protocol.
#[derive(Debug)]
struct Rbc;

impl Protocol<SP> for Rbc {
    type Class = Opq;
    type SharedData = BuildData<SP>;
    /// The value to broadcast (for the sender).
    type PrivateData = Option<Value>;
    type Output = Option<Value>;

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<TestVerifier> {
        shared_data.all_parties()
    }

    fn make_secret_inputs(private_data: &Self::PrivateData) -> SecretInputs {
        private_data.as_ref().map_or_else(SecretInputs::new, |value| {
            SecretInputs::new().input("to_broadcast", *value)
        })
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, Option<Value>>>, RuntimeError> {
        let to_broadcast = secret_input::<SP, Value>("to_broadcast");
        reliable_broadcast(context, shared_data, Some(&to_broadcast))
    }
}

/// Two reliable broadcasts from the same sender, distinguished by prefixes; the result is the sum of both.
#[derive(Debug)]
struct TwoRbcs;

impl Protocol<SP> for TwoRbcs {
    type Class = Opq;
    type SharedData = BuildData<SP>;
    type PrivateData = Option<Value>;
    type Output = Option<Value>;

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<TestVerifier> {
        shared_data.all_parties()
    }

    fn make_secret_inputs(private_data: &Self::PrivateData) -> SecretInputs {
        Rbc::make_secret_inputs(private_data)
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, Option<Value>>>, RuntimeError> {
        let to_broadcast = secret_input::<SP, Value>("to_broadcast");
        let first = with_prefix("first", || {
            reliable_broadcast(context, shared_data, Some(&to_broadcast))
        })?;
        let second = with_prefix("second", || {
            reliable_broadcast(context, shared_data, Some(&to_broadcast))
        })?;
        Ok(compute_scalar_opaque("sum", (&first, &second), |(first, second)| {
            Ok(first.zip(*second).map(|(first, second)| first + second))
        }))
    }
}

fn signers(num: u8) -> Vec<TestSigner> {
    (1..=num).map(TestSigner::new).collect()
}

/// Creates the sessions, with the first party being the sender of `111`.
fn make_sessions(
    rng: &mut ChaCha8Rng,
    signers: Vec<TestSigner>,
    build_data: &BuildData<SP>,
    sender_replacements: &[&Replacement<SP>],
) -> Vec<Session<SP, Rbc>> {
    let sender = signers[0].verifying_key();
    let session_id = SessionId::from_seed(b"rbc test");
    signers
        .into_iter()
        .map(|signer| {
            if signer.verifying_key() == sender {
                Session::new_with_replacements(
                    rng,
                    session_id.clone(),
                    signer,
                    &Some(111),
                    build_data,
                    sender_replacements,
                )
                .unwrap()
            } else {
                Session::new(rng, session_id.clone(), signer, &None, build_data).unwrap()
            }
        })
        .collect()
}

fn output(report: &SessionReport<SP, Rbc>) -> Option<Value> {
    *report.success_ref().unwrap_or_else(|| panic!("{}", report.outcome))
}

#[test]
fn happy_path() {
    let signers = signers(4);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let build_data = BuildData::new(&ids.iter().copied().collect(), &ids[0], 1).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let sessions = make_sessions(&mut rng, signers, &build_data, &[]);
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    for id in &ids {
        assert_eq!(output(&results.reports[id]), Some(111));
    }
}

#[test]
fn happy_path_distinct_sender() {
    let signers = signers(5);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let mut receivers = ids.iter().copied().collect::<BTreeSet<_>>();
    receivers.remove(&ids[0]);
    let build_data = BuildData::new(&receivers, &ids[0], 1).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let sessions = make_sessions(&mut rng, signers, &build_data, &[]);
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    assert_eq!(output(&results.reports[&ids[0]]), None);
    for id in &ids[1..] {
        assert_eq!(output(&results.reports[id]), Some(111));
    }
}

#[test]
fn happy_path_n_of_n() {
    let signers = signers(3);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let build_data = BuildData::new(&ids.iter().copied().collect(), &ids[0], 0).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let sessions = make_sessions(&mut rng, signers, &build_data, &[]);
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    for id in &ids {
        assert_eq!(output(&results.reports[id]), Some(111));
    }
}

#[test]
fn unresponsive_party() {
    let signers = signers(4);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let build_data = BuildData::new(&ids.iter().copied().collect(), &ids[0], 1).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let sessions = make_sessions(&mut rng, signers, &build_data, &[]);

    // Party 3 does not forward the value it received to anyone.
    let runner = RunSyncConfig::default().block_messages(BlockMessagesRule {
        source: Some(ids[2]),
        name: Some(FullName::new_with_prefix(&["echo"]).unwrap()),
        destination: None,
    });
    let results = runner.run_sessions(&mut rng, sessions).unwrap();

    assert_eq!(output(&results.reports[&ids[0]]), Some(111));
    assert_eq!(output(&results.reports[&ids[1]]), Some(111));
    assert_eq!(output(&results.reports[&ids[3]]), Some(111));
    assert!(matches!(
        results.reports[&ids[2]].outcome,
        SessionOutcome::Unfinishable(_)
    ));
}

#[expect(clippy::unnecessary_wraps)]
fn malicious_make_shards(orig_value: &(Scheme, FullShardSet)) -> Result<(Scheme, FullShardSet), RuntimeError> {
    let (scheme, mut shards) = orig_value.clone();
    for shard in shards.as_mut() {
        if shard.kind() == ShardKind::Recovery {
            shard.data_mut().fill(0xff);
            break;
        }
    }
    Ok((scheme, shards))
}

#[test]
fn sender_fault() {
    let signers = signers(4);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let build_data = BuildData::new(&ids.iter().copied().collect(), &ids[0], 1).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let replacement = Replacement::<SP>::compute_scalar(&["scheme_and_shards"], malicious_make_shards).unwrap();
    let sessions = make_sessions(&mut rng, signers, &build_data, &[&replacement]);
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    for report in results.reports.values() {
        let evidence = &report.provable_errors[&ids[0]];
        assert!(evidence.description().ends_with("Sender error: Merkle root mismatch"));
        // The evidence consists of the shards the sender sent to the other parties, forwarded by them.
        let verdict = evidence.verify(&build_data).unwrap();
        assert!(matches!(verdict, EvidenceVerdict::Valid), "{verdict}");
    }
}

#[test]
fn prefixed() {
    let signers = signers(4);
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let build_data = BuildData::new(&ids.iter().copied().collect(), &ids[0], 1).unwrap();

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::from_seed(b"rbc test");
    let sessions = signers
        .into_iter()
        .map(|signer| {
            let private_data = (signer.verifying_key() == ids[0]).then_some(111);
            Session::<SP, TwoRbcs>::new(&mut rng, session_id.clone(), signer, &private_data, &build_data).unwrap()
        })
        .collect();
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    for id in &ids {
        let report = &results.reports[id];
        assert_eq!(report.success_ref(), Some(&Some(222)), "{}", report.outcome);
    }
}

#[test]
fn too_many_faulty_parties() {
    let ids = signers(3).iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    assert!(BuildData::<SP>::new(&ids.iter().copied().collect(), &ids[0], 1).is_err());
}
