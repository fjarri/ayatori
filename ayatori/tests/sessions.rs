//! End-to-end tests: building protocols with the typed graph API and running the sessions.

#![cfg(feature = "dev")]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};

use ayatori::{
    dev::{BinaryFormat, Replacement, TestSessionParams, TestSigner, TestVerifier, run_sessions_sync},
    protocol_author_api::{
        Att, BuildContext, Collection, Either, EvidenceVerdict, MergedValue, Node, Opq, Protocol, RuntimeError, Scalar,
        SecretInputs, SenderError, ThirdPartyError, Unatt, UnattributableFailure, broadcast_message, collect,
        collect_into, compute_fork_public, compute_mapping_opaque, compute_mapping_provable,
        compute_scalar_attributable, compute_scalar_opaque, compute_scalar_public, compute_scalar_unattributable,
        direct_message, first_of, forwarded_message, merge, public_input, secret_input, secret_rng, with_prefix,
    },
    protocol_user_api::{Session, SessionId, SessionOutcome, SessionReport, ThresholdGroup},
    signature::rand_core::{Rng, SeedableRng},
};
use rand_chacha::ChaCha8Rng;

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

fn ids(ids: &[u8]) -> BTreeSet<TestVerifier> {
    ids.iter().copied().map(TestVerifier::new).collect()
}

fn others(context: &BuildContext<SP>, all: &BTreeSet<TestVerifier>) -> BTreeSet<TestVerifier> {
    all.iter().filter(|id| *id != context.my_id()).copied().collect()
}

#[derive(Debug, Clone)]
struct Shared {
    all: BTreeSet<TestVerifier>,
    modulus: u64,
}

impl Shared {
    fn new(modulus: u64) -> Self {
        Self {
            all: ids(&[1, 2, 3]),
            modulus,
        }
    }
}

/// Runs a session for each party, with the private data given for each.
fn run<P: Protocol<SP>>(
    shared: &P::SharedData,
    private: impl Fn(u8) -> P::PrivateData,
    replacements: &BTreeMap<u8, Vec<Replacement<SP>>>,
) -> BTreeMap<TestVerifier, SessionReport<SP, P>> {
    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::from_seed(b"test session");
    let sessions = (1..=3)
        .map(|id| {
            let signer = TestSigner::new(id);
            match replacements.get(&id) {
                None => Session::<SP, P>::new(&mut rng, session_id.clone(), signer, &private(id), shared).unwrap(),
                Some(replacements) => Session::<SP, P>::new_with_replacements(
                    &mut rng,
                    session_id.clone(),
                    signer,
                    &private(id),
                    shared,
                    &replacements.iter().collect::<Vec<_>>(),
                )
                .unwrap(),
            }
        })
        .collect();
    run_sessions_sync(&mut rng, sessions).unwrap().reports
}

/// Everyone broadcasts their secret value and sends `value + their ID` to everyone directly;
/// the broadcasted values are checked to be less than the public modulus.
/// The result is the sum of everything.
#[derive(Debug)]
struct Sum;

impl Protocol<SP> for Sum {
    type Class = Opq;
    type SharedData = Shared;
    type PrivateData = u64;
    type Output = u64;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new().input("x", *private_data)
    }

    fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let others = others(context, &shared_data.all);
        let group = ThresholdGroup::new(&others);

        let modulus = public_input::<SP, u64>("modulus", shared_data.modulus);
        let x = secret_input::<SP, u64>("x");
        // A separate node so that it can be replaced in tests.
        let to_send = compute_scalar_opaque("to_send", &x, |x| Ok(*x));
        let to_send_dm = compute_mapping_opaque("to_send_dm", &x, |id, x| Ok(x + u64::from(id.id())));

        let (bc_out, bc_in) = broadcast_message::<SP, u64>("bc");
        let (dm_out, dm_in) = direct_message::<SP, u64>("dm");
        let bc_sent = bc_out.send(&to_send, &others);
        let dm_sent = dm_out.send(&to_send_dm, &others);

        let valid = compute_mapping_provable("valid", (&modulus, &bc_in.receive()), |_id, (modulus, x)| {
            if x < modulus {
                Ok(*x)
            } else {
                Err(SenderError::new("out of range").into())
            }
        });
        let bcs = collect(&valid, &group);
        let dms = collect(&dm_in.receive(), &group);

        compute_scalar_opaque("result", (&x, &bcs, &dms), |(x, bcs, dms)| {
            Ok(x + bcs.values().sum::<u64>() + dms.values().sum::<u64>())
        })
        .when(&bc_sent)?
        .when(&dm_sent)
    }
}

#[test]
fn sum_succeeds() {
    let shared = Shared::new(100);
    let reports = run::<Sum>(&shared, |id| u64::from(id) * 10, &BTreeMap::new());
    // Broadcasts: 10 + 20 + 30; direct messages to party `i`: the sum of the other two values plus `2 i`.
    for (id, report) in &reports {
        let i = u64::from(id.id());
        let expected = 60 + (60 - i * 10) + 2 * i;
        assert_eq!(report.success_ref(), Some(&expected), "{id:?}: {}", report.outcome);
        assert!(report.provable_errors.is_empty());
    }
}

#[test]
fn provable_error_with_evidence() {
    let shared = Shared::new(100);
    // Party 2 broadcasts an out-of-range value.
    let replacement = Replacement::compute_scalar(&["to_send"], |_x: &u64| Ok(1000)).unwrap();
    let replacements = BTreeMap::from([(2, vec![replacement])]);
    let reports = run::<Sum>(&shared, |id| u64::from(id) * 10, &replacements);

    // Party 2 itself did not see anything wrong.
    assert!(reports[&TestVerifier::new(2)].success_ref().is_some());

    for id in [1, 3] {
        let report = &reports[&TestVerifier::new(id)];
        assert!(
            matches!(report.outcome, SessionOutcome::Unfinishable(_)),
            "{}",
            report.outcome
        );
        assert_eq!(
            report.provable_errors.keys().copied().collect::<Vec<_>>(),
            [TestVerifier::new(2)]
        );
        let evidence = &report.provable_errors[&TestVerifier::new(2)];
        assert!(matches!(evidence.verify(&shared).unwrap(), EvidenceVerdict::Valid));

        // With a different modulus the value is fine, so the evidence does not hold.
        let verdict = evidence.verify(&Shared::new(10000)).unwrap();
        assert!(
            matches!(&verdict, EvidenceVerdict::Invalid(message) if message.contains("succeeded")),
            "{verdict}"
        );
    }
}

/// Everyone broadcasts a random value; the result is the sum.
#[derive(Debug)]
struct RandomSum;

impl Protocol<SP> for RandomSum {
    type Class = Opq;
    type SharedData = Shared;
    type PrivateData = ();
    type Output = u64;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(_private_data: &()) -> SecretInputs {
        SecretInputs::new()
    }

    fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let others = others(context, &shared_data.all);
        let rng = secret_rng::<SP>();
        let x = compute_scalar_opaque("x", &rng, |mut rng: ChaCha8Rng| Ok(rng.next_u64() >> 8));
        let (out, in_) = broadcast_message::<SP, u64>("x");
        let sent = out.send(&x, &others);
        let xs = collect(&in_.receive(), &ThresholdGroup::new(&others));
        compute_scalar_opaque("result", (&x, &xs), |(x, xs)| Ok(x + xs.values().sum::<u64>())).when(&sent)
    }
}

#[test]
fn rng() {
    let shared = Shared::new(100);
    let reports = run::<RandomSum>(&shared, |_id| (), &BTreeMap::new());
    let outputs = reports
        .values()
        .map(|report| *report.success_ref().unwrap())
        .collect::<BTreeSet<_>>();
    // Everyone got the same sum.
    assert_eq!(outputs.len(), 1);
}

/// A fork on the public modulus, with an exchange of messages only on one branch.
#[derive(Debug)]
struct ForkMerge;

impl Protocol<SP> for ForkMerge {
    type Class = Opq;
    type SharedData = Shared;
    type PrivateData = u64;
    type Output = MergedValue<u64, u64>;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new().input("x", *private_data)
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &Shared,
    ) -> Result<Node<Opq, Scalar<SP, MergedValue<u64, u64>>>, RuntimeError> {
        let others = others(context, &shared_data.all);
        let modulus = public_input::<SP, u64>("modulus", shared_data.modulus);
        let (big, small) = compute_fork_public(["fork", "big", "small"], &modulus, |m| {
            Ok(if *m > 10 { Either::Left(*m) } else { Either::Right(*m) })
        })
        .outputs();

        // Only exchanged when the modulus is big.
        let x = secret_input::<SP, u64>("x");
        let x = compute_scalar_opaque("to_send", &x, |x| Ok(*x)).when(&big)?;
        let (out, in_) = broadcast_message::<SP, u64>("x");
        let sent = out.send(&x, &others);
        let xs = collect(&in_.receive(), &ThresholdGroup::new(&others));
        let big_result =
            compute_scalar_opaque("big_result", (&x, &xs), |(x, xs)| Ok(x + xs.values().sum::<u64>())).when(&sent)?;

        let small_result = compute_scalar_public("small_result", &small, |m| Ok(*m));
        merge(&big_result, &small_result)
    }
}

#[test]
fn fork_and_merge() {
    let reports = run::<ForkMerge>(&Shared::new(100), u64::from, &BTreeMap::new());
    for report in reports.values() {
        assert!(matches!(report.success_ref().unwrap().get(), Either::Left(6)));
    }

    let reports = run::<ForkMerge>(&Shared::new(5), u64::from, &BTreeMap::new());
    for report in reports.values() {
        assert!(matches!(report.success_ref().unwrap().get(), Either::Right(5)));
    }
}

/// A sub-protocol: everyone broadcasts a secret input; the result is the sum.
fn sub_protocol(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
    let others = others(context, &shared_data.all);
    let x = secret_input::<SP, u64>("x");
    let (out, in_) = broadcast_message::<SP, u64>("x");
    let sent = out.send(&x, &others);
    let xs = collect(&in_.receive(), &ThresholdGroup::new(&others));
    compute_scalar_opaque("result", (&x, &xs), |(x, xs)| Ok(x + xs.values().sum::<u64>())).when(&sent)
}

/// The sub-protocol twice, with the same node names and labels, distinguished by prefixes.
#[derive(Debug)]
struct Nested;

impl Protocol<SP> for Nested {
    type Class = Opq;
    type SharedData = Shared;
    type PrivateData = u64;
    type Output = u64;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new()
            .input("first/x", *private_data)
            .input("second/x", *private_data * 100)
    }

    fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let first = with_prefix("first", || sub_protocol(context, shared_data))?;
        let second = with_prefix("second", || sub_protocol(context, shared_data))?;
        Ok(compute_scalar_opaque("result", (&first, &second), |(a, b)| Ok(a + b)))
    }
}

#[test]
fn nested_protocols() {
    let reports = run::<Nested>(&Shared::new(100), u64::from, &BTreeMap::new());
    for report in reports.values() {
        assert_eq!(report.success_ref(), Some(&606), "{}", report.outcome);
    }
}

/// Everyone broadcasts a value; the value 13 is blamed on its sender (without evidence),
/// and the value 0 is an unattributable failure.
#[derive(Debug)]
struct Blame;

impl Protocol<SP> for Blame {
    type Class = Unatt;
    type SharedData = Shared;
    type PrivateData = u64;
    type Output = u64;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new().input("x", *private_data)
    }

    fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Unatt, Scalar<SP, u64>>, RuntimeError> {
        let others = others(context, &shared_data.all);
        let x = secret_input::<SP, u64>("x");
        let (out, in_) = broadcast_message::<SP, u64>("x");
        let sent = out.send(&x, &others);
        let xs = collect(&in_.receive(), &ThresholdGroup::new(&others));
        let checked: Node<Att, _> = compute_scalar_attributable("checked", &xs, |xs| {
            for (id, x) in xs.iter() {
                if *x == 13 {
                    return Err(ThirdPartyError::new("unlucky number", id).into());
                }
            }
            Ok(xs.values().sum::<u64>())
        });
        compute_scalar_unattributable("result", &checked, |sum| {
            if *sum == 0 {
                Err(UnattributableFailure::Failure("zero sum".into()))
            } else {
                Ok(*sum)
            }
        })
        .when(&sent)
    }
}

#[test]
fn attributable_error() {
    let reports = run::<Blame>(&Shared::new(100), |id| if id == 3 { 13 } else { 1 }, &BTreeMap::new());
    for id in [1, 2] {
        let report = &reports[&TestVerifier::new(id)];
        assert!(report.success_ref().is_none());
        assert!(report.provable_errors.is_empty());
        assert_eq!(
            report.attributable_errors.keys().copied().collect::<Vec<_>>(),
            [TestVerifier::new(3)]
        );
    }
}

#[test]
fn unattributable_failure() {
    let reports = run::<Blame>(&Shared::new(100), |_id| 0, &BTreeMap::new());
    for report in reports.values() {
        assert!(
            matches!(report.outcome, SessionOutcome::UnattributableFailure(_)),
            "{}",
            report.outcome
        );
    }
}

#[test]
fn missing_secret_input() {
    /// The same graph as [`Sum`], but without the secret input.
    #[derive(Debug)]
    struct Missing;

    impl Protocol<SP> for Missing {
        type Class = Opq;
        type SharedData = Shared;
        type PrivateData = ();
        type Output = u64;

        fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
            shared_data.all.clone()
        }

        fn make_secret_inputs(_private_data: &()) -> SecretInputs {
            // Unused inputs are allowed.
            SecretInputs::new().input("y", 1u64)
        }

        fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
            Sum::build(context, shared_data)
        }
    }

    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::from_seed(b"test session");
    let error =
        Session::<SP, Missing>::new(&mut rng, session_id, TestSigner::new(1), &(), &Shared::new(1)).unwrap_err();
    assert!(format!("{error:?}").contains("not given: x"), "{error:?}");
}

/// Everyone broadcasts a value; party 2 sends a value of a wrong type.
#[derive(Debug)]
struct WrongType;

impl Protocol<SP> for WrongType {
    type Class = Opq;
    type SharedData = Shared;
    type PrivateData = u64;
    type Output = u64;

    fn all_participants(shared_data: &Shared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new().input("x", *private_data)
    }

    fn build(context: &BuildContext<SP>, shared_data: &Shared) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let others = others(context, &shared_data.all);
        let x = secret_input::<SP, u64>("x");
        let (out, in_) = broadcast_message::<SP, u64>("x");
        let sent = if *context.my_id() == TestVerifier::new(2) {
            let (bad_out, _bad_in) = broadcast_message::<SP, String>("x");
            let bad = compute_scalar_opaque("bad", &x, |x| Ok(format!("{x}")));
            bad_out.send(&bad, &others)
        } else {
            out.send(&x, &others)
        };
        let xs = collect(&in_.receive(), &ThresholdGroup::new(&others));
        compute_scalar_opaque("result", (&x, &xs), |(x, xs)| Ok(x + xs.values().sum::<u64>())).when(&sent)
    }
}

#[test]
fn deserialization_error_with_evidence() {
    let shared = Shared::new(100);
    let reports = run::<WrongType>(&shared, u64::from, &BTreeMap::new());
    for id in [1, 3] {
        let report = &reports[&TestVerifier::new(id)];
        let evidence = &report.provable_errors[&TestVerifier::new(2)];
        assert!(evidence.description().contains("Failed to deserialize"));
        assert!(matches!(evidence.verify(&shared).unwrap(), EvidenceVerdict::Valid));
    }
}

#[cfg(feature = "tokio")]
mod tokio_runners {
    use ayatori::{
        dev::tokio::{SessionRunner, run_sessions_async},
        protocol_user_api::{
            BroadcastsSupported, DirectMessagesOnly, SessionRunnerConfiguration,
            tokio::{par_run_session, run_session},
        },
    };

    use super::*;

    async fn async_run<F, C>(runner: F)
    where
        F: for<'a> SessionRunner<'a, SP, Sum, C>,
        C: SessionRunnerConfiguration<SP>,
    {
        let shared = Shared::new(100);
        let mut rng = ChaCha8Rng::seed_from_u64(123);
        let session_id = SessionId::from_seed(b"test session");
        let sessions = (1..=3)
            .map(|id| {
                Session::<SP, Sum>::new(
                    &mut rng,
                    session_id.clone(),
                    TestSigner::new(id),
                    &u64::from(id),
                    &shared,
                )
                .unwrap()
            })
            .collect();
        let reports = run_sessions_async::<SP, Sum, _, C>(&mut rng, sessions, runner)
            .await
            .unwrap()
            .reports;
        for (id, report) in &reports {
            let i = u64::from(id.id());
            let expected = 6 + (6 - i) + 2 * i;
            assert_eq!(report.success_ref(), Some(&expected), "{id:?}: {}", report.outcome);
        }
    }

    #[tokio::test]
    async fn run_dms_only() {
        async_run::<_, DirectMessagesOnly>(run_session::<SP, Sum, DirectMessagesOnly>).await;
    }

    #[tokio::test]
    async fn run_with_bcs() {
        async_run::<_, BroadcastsSupported>(run_session::<SP, Sum, BroadcastsSupported>).await;
    }

    #[tokio::test]
    async fn par_run() {
        async_run::<_, DirectMessagesOnly>(par_run_session::<SP, Sum, DirectMessagesOnly>).await;
    }
}

#[derive(Debug, Clone)]
struct EchoShared {
    all: BTreeSet<TestVerifier>,
    /// This party forwards the messages from a wrong channel.
    cheating_forwarder: Option<TestVerifier>,
}

impl EchoShared {
    fn new(cheating_forwarder: Option<u8>) -> Self {
        Self {
            all: ids(&[1, 2, 3]),
            cheating_forwarder: cheating_forwarder.map(TestVerifier::new),
        }
    }
}

/// Everyone sends their secret value to everyone directly (through two channels, `x` and `y`),
/// and forwards the received values of `x` to everyone. The values are checked to be consistent
/// (the same value sent to everyone).
///
/// The result is the sum of the consistent values, the sum of the values received through `y`,
/// and the smallest number of forwarders in a collection with a lower quorum.
#[derive(Debug)]
struct Echo;

impl Protocol<SP> for Echo {
    type Class = Opq;
    type SharedData = EchoShared;
    type PrivateData = u64;
    type Output = (u64, u64, usize);

    fn all_participants(shared_data: &EchoShared) -> BTreeSet<TestVerifier> {
        shared_data.all.clone()
    }

    fn make_secret_inputs(private_data: &u64) -> SecretInputs {
        SecretInputs::new().input("x", *private_data)
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &EchoShared,
    ) -> Result<Node<Opq, Scalar<SP, (u64, u64, usize)>>, RuntimeError> {
        let all = &shared_data.all;
        let my_id = *context.my_id();
        let group = ThresholdGroup::new(all);

        let x = secret_input::<SP, u64>("x");
        // A separate node so that it can be replaced in tests.
        let to_send = compute_mapping_opaque("to_send", &x, |_id, x| Ok(*x));

        let (x_out, x_in) = direct_message::<SP, u64>("x");
        let (y_out, y_in) = direct_message::<SP, u64>("y");
        let x_sent = x_out.send(&to_send, all);
        let y_sent = y_out.send(&to_send, all);
        let x_fwd = x_in.receive_forwardable();
        let y_fwd = y_in.receive_forwardable();

        let (echo_out, echo_in) = forwarded_message::<SP, u64>("echo");
        let echo_sent = if shared_data.cheating_forwarder == Some(my_id) {
            echo_out.send(&y_fwd, all, all)
        } else {
            echo_out.send(&x_fwd, all, all)
        };

        let echoes = echo_in.receive("x", all);
        let full = echoes.collect(&group);
        let partial = echoes.collect_into("partial", &ThresholdGroup::new_threshold(all, 2));

        let consistent = compute_mapping_provable("consistent", &full, move |id, values: &Collection<SP, u64>| {
            let mut iter = values.values();
            let first = *iter
                .next()
                .ok_or_else(|| RuntimeError::new("The collection cannot be empty"))?;
            // TODO (#9): a party does not blame itself.
            if *id == my_id || iter.all(|value| *value == first) {
                Ok(first)
            } else {
                Err(SenderError::new("inconsistent values").into())
            }
        });
        let partial_sizes = compute_mapping_provable("partial_size", &partial, |_id, values: &Collection<SP, u64>| {
            Ok(values.len())
        });

        let consistent = collect(&consistent, &group);
        let partial_sizes = collect_into("partial_sizes", &partial_sizes, &group);
        let ys = collect(&y_fwd.unpack(), &group);
        let either_sent = first_of(&x_sent, &y_sent);

        compute_scalar_opaque(
            "result",
            (&consistent, &ys, &partial_sizes),
            |(consistent, ys, partial_sizes)| {
                Ok((
                    consistent.values().sum::<u64>(),
                    ys.values().sum::<u64>(),
                    partial_sizes.values().copied().min().unwrap_or(0),
                ))
            },
        )
        .when(&either_sent)?
        .when(&x_sent)?
        .when(&y_sent)?
        .when(&echo_sent)
    }
}

#[test]
fn forwarding_succeeds() {
    let shared = EchoShared::new(None);
    let reports = run::<Echo>(&shared, |id| u64::from(id) * 10, &BTreeMap::new());
    for (id, report) in &reports {
        let (consistent, ys, partial) = *report
            .success_ref()
            .unwrap_or_else(|| panic!("{id:?}: {}", report.outcome));
        assert_eq!(consistent, 60);
        assert_eq!(ys, 60);
        assert!(partial >= 2);
        assert!(report.provable_errors.is_empty());
    }
}

#[test]
fn forwarding_inconsistent_sender() {
    let shared = EchoShared::new(None);
    // Party 3 sends different values to different parties.
    let replacement =
        Replacement::compute_mapping(&["to_send"], |id: &TestVerifier, x: &u64| Ok(x + u64::from(id.id()))).unwrap();
    let replacements = BTreeMap::from([(3, vec![replacement])]);
    let reports = run::<Echo>(&shared, |id| u64::from(id) * 10, &replacements);

    for id in [1, 2] {
        let report = &reports[&TestVerifier::new(id)];
        assert!(
            matches!(report.outcome, SessionOutcome::Unfinishable(_)),
            "{}",
            report.outcome
        );
        assert_eq!(
            report.provable_errors.keys().copied().collect::<Vec<_>>(),
            [TestVerifier::new(3)]
        );
        // The evidence consists of the values party 3 sent to the other parties, forwarded by them.
        let evidence = &report.provable_errors[&TestVerifier::new(3)];
        assert!(evidence.description().contains("inconsistent values"));
        let verdict = evidence.verify(&shared).unwrap();
        assert!(matches!(verdict, EvidenceVerdict::Valid), "{verdict}");
    }
}

#[test]
fn forwarding_cheating_forwarder() {
    // Party 2 forwards the values from a wrong channel.
    let shared = EchoShared::new(Some(2));
    let reports = run::<Echo>(&shared, |id| u64::from(id) * 10, &BTreeMap::new());

    for id in [1, 3] {
        let report = &reports[&TestVerifier::new(id)];
        assert!(
            matches!(report.outcome, SessionOutcome::Unfinishable(_)),
            "{}",
            report.outcome
        );
        assert_eq!(
            report.provable_errors.keys().copied().collect::<Vec<_>>(),
            [TestVerifier::new(2)]
        );
        let evidence = &report.provable_errors[&TestVerifier::new(2)];
        assert!(
            evidence.description().contains("Expected a value `x`"),
            "{}",
            evidence.description()
        );
        // The evidence is verified against the graph of the party that reported it.
        let verdict = evidence.verify(&shared).unwrap();
        assert!(matches!(verdict, EvidenceVerdict::Valid), "{verdict}");
    }
}
