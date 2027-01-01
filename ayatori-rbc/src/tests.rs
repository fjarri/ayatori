#![expect(clippy::indexing_slicing)]

use alloc::{collections::BTreeSet, vec::Vec};

use rand_chacha::ChaCha8Rng;

use ayatori::{
    dev::{
        BinaryFormat, BlockMessagesRule, Replacement, RunSyncConfig, TestSessionParams, TestSigner, run_sessions_sync,
    },
    protocol_author_api::{
        Args, BuildContext, CallContext, FullName, ProtocolInputs, TComputeScalar, UnattributableError, Value,
        compute_scalar,
    },
    protocol_user_api::*,
    signature::{
        Keypair,
        rand_core::{SeedableRng, TryRng},
    },
};

use crate::{
    BuildData, rbc_receiver, rbc_sender,
    sharding::{FullShardSet, Scheme, ShardKind},
};

type Data = u64;

#[derive_where::derive_where(Debug, Clone)]
struct SharedData<SP: SessionParameters> {
    sender: Option<SP::Verifier>,
    receivers: BTreeSet<SP::Verifier>,
    max_faulty_parties: usize,
}

struct WrapperProtocol;

impl<SP: SessionParameters> Protocol<SP> for WrapperProtocol {
    type PrivateData = ();
    type BuildData = SharedData<SP>;
    type SharedData = SharedData<SP>;
    type OutputNode = TComputeScalar<SP, Option<Data>>;

    fn make_build_data(shared_data: &Self::SharedData) -> Self::BuildData {
        shared_data.clone()
    }

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        let mut all_parties = shared_data.receivers.clone();
        if let Some(sender) = &shared_data.sender {
            all_parties.insert(sender.clone());
        }
        all_parties
    }

    fn build(
        context: &BuildContext<SP, Self>,
        inputs: ProtocolInputs<SP, Self>,
    ) -> Result<Self::OutputNode, RuntimeError> {
        let build_data = context.build_data();
        let rbc_build_data = BuildData::new(
            context.my_id(),
            &build_data.receivers,
            build_data.sender.as_ref(),
            build_data.max_faulty_parties,
        )?;
        if build_data.sender.is_some() {
            Ok(rbc_receiver(&rbc_build_data, ()))
        } else {
            let to_broadcast = compute_scalar("to_broadcast", (inputs.rng(),), |mut rng: (SP::Rng,)| {
                Ok(rng.0.try_next_u64().unwrap())
            });
            Ok(rbc_sender(&rbc_build_data, (&to_broadcast,)))
        }
    }
}

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;
type S = Session<SP, WrapperProtocol>;

#[test]
fn happy_path() {
    let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let receivers = BTreeSet::from_iter(ids.iter().copied());

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers
        .into_iter()
        .map(|signer| {
            let shared_data = if signer.verifying_key() == ids[0] {
                SharedData {
                    receivers: receivers.clone(),
                    sender: None,
                    max_faulty_parties: 1,
                }
            } else {
                SharedData {
                    receivers: receivers.clone(),
                    sender: Some(ids[0]),
                    max_faulty_parties: 1,
                }
            };
            S::new(&mut rng, session_id.clone(), signer, &(), &shared_data).unwrap()
        })
        .collect::<Vec<_>>();
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    let value = results.reports[&ids[0]].success_ref().unwrap();
    assert!(value.is_some());

    assert_eq!(results.reports[&ids[1]].success_ref().unwrap(), value);
    assert_eq!(results.reports[&ids[2]].success_ref().unwrap(), value);
}

#[test]
fn happy_path_distinct_sender() {
    let signers = (1..5).map(TestSigner::new).collect::<Vec<_>>();
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let mut receivers = BTreeSet::from_iter(ids.iter().copied());
    receivers.remove(&ids[0]);

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers
        .into_iter()
        .map(|signer| {
            let shared_data = if signer.verifying_key() == ids[0] {
                SharedData {
                    receivers: receivers.clone(),
                    sender: None,
                    max_faulty_parties: 1,
                }
            } else {
                SharedData {
                    receivers: receivers.clone(),
                    sender: Some(ids[0]),
                    max_faulty_parties: 1,
                }
            };
            S::new(&mut rng, session_id.clone(), signer, &(), &shared_data).unwrap()
        })
        .collect::<Vec<_>>();
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    assert_eq!(results.reports[&ids[0]].success_ref().unwrap(), &None);

    let value = results.reports[&ids[1]].success_ref().unwrap();
    assert!(value.is_some());

    assert_eq!(results.reports[&ids[2]].success_ref().unwrap(), value);
    assert_eq!(results.reports[&ids[3]].success_ref().unwrap(), value);
}

#[test]
fn happy_path_n_of_n() {
    let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let receivers = BTreeSet::from_iter(ids.iter().copied());

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers
        .into_iter()
        .map(|signer| {
            let shared_data = if signer.verifying_key() == ids[0] {
                SharedData {
                    receivers: receivers.clone(),
                    sender: None,
                    max_faulty_parties: 0,
                }
            } else {
                SharedData {
                    receivers: receivers.clone(),
                    sender: Some(ids[0]),
                    max_faulty_parties: 0,
                }
            };
            S::new(&mut rng, session_id.clone(), signer, &(), &shared_data).unwrap()
        })
        .collect::<Vec<_>>();
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    let value = results.reports[&ids[0]].success_ref().unwrap();
    assert!(value.is_some());

    assert_eq!(results.reports[&ids[1]].success_ref().unwrap(), value);
    assert_eq!(results.reports[&ids[2]].success_ref().unwrap(), value);
}

#[test]
fn unresponsive_party() {
    let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let receivers = BTreeSet::from_iter(ids.iter().copied());

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers
        .into_iter()
        .map(|signer| {
            let shared_data = if signer.verifying_key() == ids[0] {
                SharedData {
                    receivers: receivers.clone(),
                    sender: None,
                    max_faulty_parties: 1,
                }
            } else {
                SharedData {
                    receivers: receivers.clone(),
                    sender: Some(ids[0]),
                    max_faulty_parties: 1,
                }
            };
            S::new(&mut rng, session_id.clone(), signer, &(), &shared_data).unwrap()
        })
        .collect::<Vec<_>>();

    let runner = RunSyncConfig::default().block_messages(BlockMessagesRule {
        source: Some(ids[2]),
        name: Some(FullName::new_with_prefix(&["echo"]).unwrap()),
        destination: None,
    });

    let results = runner.run_sessions(&mut rng, sessions).unwrap();

    let value = results.reports[&ids[0]].success_ref().unwrap();
    assert!(value.is_some());

    assert_eq!(results.reports[&ids[1]].success_ref().unwrap(), value);
    assert!(matches!(
        results.reports[&ids[2]].outcome,
        SessionOutcome::Unfinishable(_)
    ));
}

#[expect(clippy::unnecessary_wraps)]
fn malicious_make_shards<SP: SessionParameters>(
    orig_value: &(Scheme, FullShardSet),
    _args: &[Value],
    _context: &CallContext<SP>,
) -> Result<(Scheme, FullShardSet), UnattributableError> {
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
    let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
    let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
    let receivers = BTreeSet::from_iter(ids.iter().copied());

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers
        .into_iter()
        .map(|signer| {
            if signer.verifying_key() == ids[0] {
                let shared_data = SharedData {
                    receivers: receivers.clone(),
                    sender: None,
                    max_faulty_parties: 1,
                };
                let replacement =
                    Replacement::<SP>::compute_scalar(&["scheme_and_shards"], malicious_make_shards).unwrap();
                S::new_with_replacements(&mut rng, session_id.clone(), signer, &(), &shared_data, &[&replacement])
                    .unwrap()
            } else {
                let shared_data = SharedData {
                    receivers: receivers.clone(),
                    sender: Some(ids[0]),
                    max_faulty_parties: 1,
                };
                S::new(&mut rng, session_id.clone(), signer, &(), &shared_data).unwrap()
            }
        })
        .collect::<Vec<_>>();
    let results = run_sessions_sync(&mut rng, sessions).unwrap();

    for report in results.reports.values() {
        assert!(report.provable_errors.contains_key(&ids[0]));
        assert!(
            report.provable_errors[&ids[0]]
                .description()
                .ends_with("Third party attributable error: Merkle root mismatch")
        );
    }
}
