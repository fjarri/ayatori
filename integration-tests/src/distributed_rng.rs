use alloc::collections::BTreeSet;

use ayatori::{protocol_author_api::*, signature::rand_core::TryRng};

#[derive(Debug)]
pub struct TestProtocol;

fn sample_value<SP: SessionParameters>(mut rng: (SP::Rng,)) -> Result<u64, UnattributableError> {
    Ok(u64::from(rng.0.try_next_u32().unwrap()))
}

fn sample_nonce<SP: SessionParameters>(mut rng: (SP::Rng,)) -> Result<u64, UnattributableError> {
    Ok(u64::from(rng.0.try_next_u32().unwrap()))
}

fn commit_to_value<SP: SessionParameters>(args: &Args<SP>) -> Result<u64, UnattributableError> {
    let b = args.get::<u64>(0)?;
    let r = args.get::<u64>(1)?;
    Ok(b + r)
}

fn verify_commitment<SP: SessionParameters>(
    _id: &SP::Verifier,
    args: &Args<SP>,
) -> Result<(), MaybeAttributableError<SenderError>> {
    let b = args.get::<u64>(1)?;
    let r = args.get::<u64>(2)?;
    let c = args.get::<u64>(0)?;
    if b + r == *c {
        Ok(())
    } else {
        Err(SenderError::new("b + r != c").into())
    }
}

fn gen_output<SP: SessionParameters>(args: &Args<SP>) -> Result<u64, UnattributableError> {
    let bs = args.get_map::<u64>(0)?;
    Ok(bs.values().copied().sum())
}

impl<SP: SessionParameters> Protocol<SP> for TestProtocol {
    type PrivateData = ();
    type SharedData = ThresholdGroup<SP::Verifier>;
    type BuildData = ThresholdGroup<SP::Verifier>;
    type OutputNode = TComputeScalar<SP, u64>;

    fn make_build_data(shared_data: &Self::SharedData) -> Self::BuildData {
        shared_data.clone()
    }

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.ids().clone()
    }

    fn build(
        context: &BuildContext<SP, Self>,
        inputs: ProtocolInputs<SP, Self>,
    ) -> Result<Self::OutputNode, RuntimeError> {
        let (message_b_out, message_b_in) = broadcast_message::<_, u64>("b");
        let (message_r_out, message_r_in) = broadcast_message::<_, u64>("r");
        let (message_c_out, message_c_in) = broadcast_message::<_, u64>("c");

        let all_parties = context.build_data();
        let my_b = compute_scalar_typed("my_b", (inputs.rng(),), sample_value::<SP>);
        let my_r = compute_scalar_typed("my_r", (inputs.rng(),), sample_nonce::<SP>);
        let my_c = compute_scalar("my_c", commit_to_value, (&my_b, &my_r));
        let c_broadcasted = message_c_out.send(&my_c, context.build_data().ids());
        let c = message_c_in.receive();
        let all_c = collect(&c, all_parties);
        let b_broadcasted = message_b_out
            .send(&my_b, context.build_data().ids())
            .with_dependency(&c_broadcasted)
            .with_dependency(&all_c);
        let r_broadcasted = message_r_out
            .send(&my_r, context.build_data().ids())
            .with_dependency(&c_broadcasted)
            .with_dependency(&all_c);
        let b = message_b_in.receive();
        let r = message_r_in.receive();
        let hash_correct = compute_mapping_sender_fallible("hash_correct", verify_commitment, (&c, &b, &r));
        let all_hash_correct = collect(&hash_correct, all_parties);
        let all_b = collect(&b, all_parties);
        let output = compute_scalar("output", gen_output, (&all_b,))
            .with_dependency(&all_hash_correct)
            .with_dependency(&b_broadcasted)
            .with_dependency(&r_broadcasted);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use rand_chacha::ChaCha8Rng;

    use ayatori::{
        dev::{BinaryFormat, TestSessionParams, TestSigner, run_sessions_sync},
        protocol_user_api::*,
        signature::{Keypair, rand_core::SeedableRng},
    };

    use super::TestProtocol;

    #[test]
    fn happy_path() {
        let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
        let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
        let party_group = ThresholdGroup::new(&ids.iter().cloned().collect());

        let mut rng = ChaCha8Rng::seed_from_u64(123);
        let session_id = SessionId::random(&mut rng).unwrap();

        let sessions = signers
            .into_iter()
            .map(|signer| {
                Session::<TestSessionParams<BinaryFormat, ChaCha8Rng>, TestProtocol>::new(
                    &mut rng,
                    session_id.clone(),
                    signer,
                    &(),
                    &party_group,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let results = run_sessions_sync(&mut rng, sessions).unwrap();

        let value = results.reports[&ids[0]].success_ref().unwrap();
        assert_eq!(results.reports[&ids[1]].success_ref().unwrap(), value);
        assert_eq!(results.reports[&ids[2]].success_ref().unwrap(), value);
    }
}
