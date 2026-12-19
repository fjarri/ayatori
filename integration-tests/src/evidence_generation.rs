//! A provable error with the evidence verified.

use alloc::collections::BTreeSet;

use ayatori::protocol_author_api::*;

#[derive(Debug)]
pub struct TestProtocol;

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

        let (message_x_out, message_x_in) = broadcast_message::<SP, u64>("x");

        let my_x = compute_scalar_public("my_x", (), |()| Ok(1));
        let x_broadcasted = message_x_out.send(&my_x, all_parties.ids());
        let x = message_x_in.receive();
        // Note that this dependency ensures that the node will send out its messages
        // before checking correctness of incoming values.
        // This means that in the test where we make one node send out incorrect values,
        // it will be able to correctly finish while the others won't.
        let x_correct = compute_mapping_provable("x_correct", &x, move |id, x| {
            // TODO (#9): since we're sending a message to ourself too, we need to account for that.
            // When short-circuiting is implemented, this function won't be called at all if `id == my_id`.
            if id == &my_id || *x == 1 {
                Ok(())
            } else {
                Err(SenderError::new("Invalid x").into())
            }
        })
        .when(&x_broadcasted)?;
        let all_x_correct = collect(&x_correct, all_parties);
        let all_x = collect(&x, all_parties);
        compute_scalar_opaque("output", &all_x, |xs| Ok(xs.values().sum::<u64>())).when(&all_x_correct)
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
        let reports = run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::new());
        for id in &ids() {
            assert_eq!(reports[id].success_ref(), Some(&3), "{}", reports[id].outcome);
        }
    }

    #[test]
    fn provable_error() {
        let ids = ids();
        let party_group = party_group();

        let replacement = Replacement::compute_scalar(&["my_x"], |_x: &u64| Ok(2)).unwrap();
        let reports = run_sessions::<TestProtocol>(&party_group, |_idx| (), &BTreeMap::from([(0, vec![replacement])]));

        assert_eq!(reports[&ids[0]].success_ref().unwrap(), &4);
        assert!(reports[&ids[0]].provable_errors.is_empty());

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
