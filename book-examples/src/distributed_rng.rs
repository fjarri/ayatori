use alloc::collections::BTreeSet;
use ayatori::{protocol_author_api::*, signature::rand_core::TryRng};

// ANCHOR: random-below
fn random_below<SP: SessionParameters>(
    mut rng: SP::Rng,
    modulus: u32,
) -> Result<u32, NonAdversarialError> {
    let value = rng
        .try_next_u32()
        .map_err(|_| RuntimeError::new("Failed to sample a random value"))?;
    Ok(value % modulus)
}
// ANCHOR_END: random-below

// ANCHOR: protocol
#[derive(Debug)]
pub struct DistributedRng;

impl<SP: SessionParameters> Protocol<SP> for DistributedRng {
    // ANCHOR_END: protocol

    // ANCHOR: class
    type Class = Opq;
    // ANCHOR_END: class

    // ANCHOR: shared-data
    type SharedData = (u32, ThresholdGroup<SP::Verifier>);

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.1.ids().clone()
    }
    // ANCHOR_END: shared-data

    // ANCHOR: private-data
    type PrivateData = u32;

    fn make_secret_inputs(private_data: &Self::PrivateData) -> SecretInputs {
        SecretInputs::new().input("y", *private_data)
    }
    // ANCHOR_END: private-data

    // ANCHOR: output
    type Output = u32;
    // ANCHOR_END: output

    // ANCHOR: build
    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, u32>>, RuntimeError> {
        // ANCHOR_END: build

        // ANCHOR: build-inputs
        let my_id = context.my_id().clone();
        let (modulus, threshold_parties) = shared_data;
        let all_parties = threshold_parties.ids();

        let x = public_input::<SP, u32>("x", *modulus);
        let y = secret_input::<SP, u32>("y");
        let rng = secret_rng::<SP>();
        // ANCHOR_END: build-inputs

        // ANCHOR: build-b
        let my_b = compute_scalar_opaque("my_b", (&rng, &x), |(rng, x)| {
            random_below::<SP>(rng, *x)
        });
        // ANCHOR_END: build-b

        // ANCHOR: build-r
        let my_r = compute_scalar_opaque("my_r", (&rng, &y), |(rng, y)| {
            random_below::<SP>(rng, *y)
        });
        // ANCHOR_END: build-r

        // ANCHOR: build-c
        let my_c = compute_scalar_opaque("my_c", (&my_b, &my_r), |(b, r)| {
            Ok(b.wrapping_add(*r))
        });
        // ANCHOR_END: build-c

        // ANCHOR: build-send-c
        let (message_c_out, message_c_in) = broadcast_message::<SP, u32>("c");
        let c_broadcasted = message_c_out.send(&my_c, all_parties);
        let c = message_c_in.receive();
        // ANCHOR_END: build-send-c

        // ANCHOR: build-collect-c
        let all_c = collect(&c, threshold_parties).when(&c_broadcasted)?;
        // ANCHOR_END: build-collect-c

        // ANCHOR: build-send-b-r
        let (message_b_out, message_b_in) = broadcast_message::<SP, u32>("b");
        let b_broadcasted = message_b_out.send(&my_b, all_parties).when(&all_c)?;
        let b = message_b_in.receive();

        let (message_r_out, message_r_in) = broadcast_message::<SP, u32>("r");
        let r_broadcasted = message_r_out.send(&my_r, all_parties).when(&all_c)?;
        let r = message_r_in.receive();
        // ANCHOR_END: build-send-b-r

        // ANCHOR: build-check-commitment
        let commitment_correct = compute_mapping_provable(
            "commitment_correct",
            (&c, &b, &r),
            move |id, (c, b, r)| {
                // TODO (#9): since we're sending a message to ourself too,
                // we can skip the verification if the message is ours.
                if id == &my_id {
                    return Ok(());
                }
                if b.wrapping_add(*r) == *c {
                    Ok(())
                } else {
                    Err(SenderError::new("b + r != c").into())
                }
            },
        );
        // ANCHOR_END: build-check-commitment

        // ANCHOR: build-finalize
        let all_commitments_correct = collect(&commitment_correct, threshold_parties)
            .when(&b_broadcasted)?
            .when(&r_broadcasted)?;
        let all_b = collect(&b, threshold_parties);
        compute_scalar_opaque("output", (&x, &all_b), |(x, all_b)| {
            Ok(all_b.values().fold(0, |sum, b| (sum + b % x) % x))
        })
        .when(&all_commitments_correct)
        // ANCHOR_END: build-finalize
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use rand_chacha::ChaCha8Rng;

    use ayatori::{
        dev::{
            BinaryFormat, Replacement, TestSessionParams, TestSigner,
            run_sessions_sync,
        },
        protocol_author_api::EvidenceVerdict,
        protocol_user_api::*,
        signature::{Keypair, rand_core::SeedableRng},
    };

    use super::DistributedRng;

    // ANCHOR: happy_path
    type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;
    type P = DistributedRng;
    type S = Session<SP, P>;

    #[test]
    fn happy_path() {
        let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
        let ids = signers
            .iter()
            .map(Keypair::verifying_key)
            .collect::<Vec<_>>();

        let private_data = 999;
        let shared_data = (1001, ThresholdGroup::new(&ids.iter().cloned().collect()));

        let mut rng = ChaCha8Rng::seed_from_u64(123);
        let session_id = SessionId::random(&mut rng).unwrap();

        let sessions = signers
            .into_iter()
            .map(|signer| {
                S::new(
                    &mut rng,
                    session_id.clone(),
                    signer,
                    &private_data,
                    &shared_data,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let results = run_sessions_sync(&mut rng, sessions).unwrap();

        let value = results.reports[&ids[0]].success_ref().unwrap();
        assert_eq!(results.reports[&ids[1]].success_ref().unwrap(), value);
        assert_eq!(results.reports[&ids[2]].success_ref().unwrap(), value);
    }
    // ANCHOR_END: happy_path

    #[test]
    fn provable_error() {
        let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
        let ids = signers
            .iter()
            .map(Keypair::verifying_key)
            .collect::<Vec<_>>();

        let private_data = 999;
        let shared_data = (1001, ThresholdGroup::new(&ids.iter().cloned().collect()));

        let mut rng = ChaCha8Rng::seed_from_u64(123);
        let session_id = SessionId::random(&mut rng).unwrap();

        // ANCHOR: replace_node
        let sessions = signers
            .into_iter()
            .enumerate()
            .map(|(idx, signer)| {
                if idx == 0 {
                    let replacement =
                        Replacement::compute_scalar(&["my_c"], |c: &u32| Ok(c + 1))
                            .unwrap();
                    S::new_with_replacements(
                        &mut rng,
                        session_id.clone(),
                        signer,
                        &private_data,
                        &shared_data,
                        &[&replacement],
                    )
                    .unwrap()
                } else {
                    S::new(
                        &mut rng,
                        session_id.clone(),
                        signer,
                        &private_data,
                        &shared_data,
                    )
                    .unwrap()
                }
            })
            .collect::<Vec<_>>();
        // ANCHOR_END: replace_node

        let results = run_sessions_sync(&mut rng, sessions).unwrap();

        let report1 = &results.reports[&ids[0]];
        assert!(report1.success_ref().is_some());
        assert!(report1.provable_errors.is_empty());

        for id in &ids[1..] {
            // ANCHOR: test_report
            let report = &results.reports[id];
            assert!(matches!(report.outcome, SessionOutcome::Unfinishable(..)));
            let evidence = &report.provable_errors[&ids[0]];
            assert!(evidence.description().ends_with("b + r != c"));
            assert!(matches!(
                evidence.verify(&shared_data).unwrap(),
                EvidenceVerdict::Valid
            ));
            // ANCHOR_END: test_report
        }
    }
}
