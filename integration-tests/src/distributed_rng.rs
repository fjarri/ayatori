//! A commit-reveal protocol: every party commits to a random value, then reveals it,
//! and the result is the sum of all the values.

use alloc::collections::BTreeSet;

use ayatori::{protocol_author_api::*, signature::rand_core::TryRng};

#[derive(Debug)]
pub struct TestProtocol;

fn sample_value<SP: SessionParameters>(mut rng: SP::Rng) -> Result<u64, NonAdversarialError> {
    let value = rng
        .try_next_u32()
        .map_err(|_| RuntimeError::new("Failed to sample a random value"))?;
    Ok(u64::from(value))
}

fn verify_commitment<SP: SessionParameters>(
    _id: &SP::Verifier,
    (c, b, r): (&u64, &u64, &u64),
) -> Result<(), MaybeAttributableError<SenderError>> {
    if b.checked_add(*r) == Some(*c) {
        Ok(())
    } else {
        Err(SenderError::new("b + r != c").into())
    }
}

impl<SP: SessionParameters> Protocol<SP> for TestProtocol {
    type Class = Opq;
    type SharedData = ThresholdGroup<SP::Verifier>;
    type PrivateData = ();
    type Output = u64;

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.ids().clone()
    }

    fn make_secret_inputs(_private_data: &Self::PrivateData) -> SecretInputs {
        SecretInputs::new()
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let my_id = context.my_id().clone();
        let all_parties = shared_data;

        let (message_b_out, message_b_in) = broadcast_message::<SP, u64>("b");
        let (message_r_out, message_r_in) = broadcast_message::<SP, u64>("r");
        let (message_c_out, message_c_in) = broadcast_message::<SP, u64>("c");

        let rng = secret_rng::<SP>();
        let my_b = compute_scalar_opaque("my_b", &rng, sample_value::<SP>);
        let my_r = compute_scalar_opaque("my_r", &rng, sample_value::<SP>);
        let my_c = compute_scalar_opaque("my_c", (&my_b, &my_r), |(b, r)| Ok(b + r));

        // Commit
        let c_broadcasted = message_c_out.send(&my_c, all_parties.ids());
        let c = message_c_in.receive();
        let all_c = collect(&c, all_parties).when(&c_broadcasted)?;

        // Reveal only after receiving everyone's commitments
        let b_broadcasted = message_b_out.send(&my_b, all_parties.ids()).when(&all_c)?;
        let r_broadcasted = message_r_out.send(&my_r, all_parties.ids()).when(&all_c)?;
        let b = message_b_in.receive();
        let r = message_r_in.receive();

        let hash_correct = compute_mapping_provable("hash_correct", (&c, &b, &r), move |id, args| {
            // TODO (#9): since we're sending a message to ourself too, we need to account for that.
            // When short-circuiting is implemented, this function won't be called at all if `id == my_id`.
            if id == &my_id {
                return Ok(());
            }
            verify_commitment::<SP>(id, args)
        });
        let all_hash_correct = collect(&hash_correct, all_parties)
            .when(&b_broadcasted)?
            .when(&r_broadcasted)?;
        let all_b = collect(&b, all_parties);

        compute_scalar_opaque("output", &all_b, |bs| Ok(bs.values().sum::<u64>())).when(&all_hash_correct)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use ayatori::{dev::Replacement, protocol_author_api::EvidenceVerdict, protocol_user_api::SessionOutcome};

    use super::TestProtocol;
    use crate::common::{ids, party_group, run_sessions};

    #[test]
    fn happy_path() {
        let ids = ids();
        let reports = run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::new());

        let value = reports[&ids[0]].success_ref().unwrap();
        assert_eq!(reports[&ids[1]].success_ref().unwrap(), value);
        assert_eq!(reports[&ids[2]].success_ref().unwrap(), value);
    }

    #[test]
    fn wrong_commitment() {
        let ids = ids();
        let party_group = party_group();

        // The first party sends a commitment that does not match the revealed values.
        let replacement = Replacement::compute_scalar(&["my_c"], |c: &u64| Ok(c + 1)).unwrap();
        let reports = run_sessions::<TestProtocol>(&party_group, |_idx| (), &BTreeMap::from([(0, vec![replacement])]));

        assert!(reports[&ids[0]].success_ref().is_some());
        for id in &ids[1..] {
            let report = &reports[id];
            assert!(
                matches!(report.outcome, SessionOutcome::Unfinishable(..)),
                "{}",
                report.outcome
            );
            assert_eq!(report.provable_errors.keys().collect::<Vec<_>>(), [&ids[0]]);
            assert!(matches!(
                report.provable_errors[&ids[0]].verify(&party_group).unwrap(),
                EvidenceVerdict::Valid
            ));
        }
    }
}
