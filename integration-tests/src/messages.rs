//! Broadcasts and direct messages, including ones not sent to every party.

use alloc::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use ayatori::protocol_author_api::*;

#[derive(Debug)]
pub struct TestProtocol;

/// Broadcasted to everyone, contains the sender's ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message1<Id>(Id);

/// Sent directly to everyone, contains the sender's and the receiver's IDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message2<Id>(Id, Id);

/// Sent directly to everyone except the sender, contains the sender's and the receiver's IDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message3<Id>(Id, Id);

fn check(condition: bool, message: &str) -> Result<(), NonAdversarialError> {
    if condition {
        Ok(())
    } else {
        Err(RuntimeError::new(message).into())
    }
}

impl<SP: SessionParameters> Protocol<SP> for TestProtocol {
    type Class = Opq;
    type SharedData = ThresholdGroup<SP::Verifier>;
    type PrivateData = ();
    type Output = ();

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.ids().clone()
    }

    fn make_secret_inputs(_private_data: &Self::PrivateData) -> SecretInputs {
        SecretInputs::new()
    }

    fn build(
        context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, ()>>, RuntimeError> {
        let my_id = context.my_id().clone();
        let all_parties = shared_data;

        let (message_x_out, message_x_in) = broadcast_message::<SP, Message1<SP::Verifier>>("x");
        let (message_y_out, message_y_in) = direct_message::<SP, Message2<SP::Verifier>>("y");
        let (message_z_out, message_z_in) = direct_message::<SP, Message3<SP::Verifier>>("z");

        let id = my_id.clone();
        let my_x = compute_scalar_public("my_x", (), move |()| Ok(Message1(id.clone())));
        let x_broadcasted = message_x_out.send(&my_x, all_parties.ids());
        let all_x = collect(&message_x_in.receive(), all_parties).when(&x_broadcasted)?;

        let id = my_id.clone();
        let my_y = compute_mapping_public("my_y", (), move |dest: &SP::Verifier, ()| {
            Ok(Message2(id.clone(), dest.clone()))
        });
        let y_sent = message_y_out.send(&my_y, all_parties.ids());
        let all_y = collect(&message_y_in.receive(), all_parties).when(&y_sent)?;

        let mut ids = all_parties.ids().clone();
        ids.remove(&my_id);
        let my_z_group = ThresholdGroup::new(&ids);
        let id = my_id.clone();
        let my_z = compute_mapping_public("my_z", (), move |dest: &SP::Verifier, ()| {
            Ok(Message3(id.clone(), dest.clone()))
        });
        let z_sent = message_z_out.send(&my_z, my_z_group.ids());
        let all_z = collect(&message_z_in.receive(), &my_z_group).when(&z_sent)?;

        Ok(compute_scalar_opaque(
            "output",
            (&all_x, &all_y, &all_z),
            move |(xs, ys, zs)| {
                for (sender, x) in xs.iter() {
                    check(sender == &x.0, "x: wrong sender")?;
                }
                for (sender, y) in ys.iter() {
                    check(sender == &y.0, "y: wrong sender")?;
                    check(my_id == y.1, "y: wrong receiver")?;
                }
                check(!zs.contains_key(&my_id), "z: received from self")?;
                for (sender, z) in zs.iter() {
                    check(sender == &z.0, "z: wrong sender")?;
                    check(my_id == z.1, "z: wrong receiver")?;
                }
                Ok(())
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::TestProtocol;
    use crate::common::{ids, party_group, run_sessions};

    #[test]
    fn happy_path() {
        let reports = run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::new());
        for id in &ids() {
            assert!(reports[id].success_ref().is_some(), "{}", reports[id].outcome);
        }
    }
}
