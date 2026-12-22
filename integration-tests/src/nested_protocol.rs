//! A protocol that uses another protocol as a part of it.

use alloc::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use ayatori::protocol_author_api::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Protocol2Message(u64);

/// The sub-protocol: everyone broadcasts the given value; the result is the sum of all of them.
fn protocol2<SP: SessionParameters>(
    party_group: &ThresholdGroup<SP::Verifier>,
    p2: &Node<Opq, Scalar<SP, u64>>,
) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
    let (message_x_out, message_x_in) = broadcast_message::<SP, Protocol2Message>("x");

    let my_x = compute_scalar_opaque("my_x", p2, |p2| Ok(Protocol2Message(*p2)));
    let x_broadcasted = message_x_out.send(&my_x, party_group.ids());
    let all_x = collect(&message_x_in.receive(), party_group).when(&x_broadcasted)?;

    Ok(compute_scalar_opaque("output", &all_x, |xs| {
        Ok(xs.values().map(|message| message.0).sum::<u64>())
    }))
}

#[derive(Debug)]
pub struct Protocol1;

#[derive(Debug, Clone)]
pub struct Protocol1SharedData<Id: PartyId> {
    p1: u64,
    party_group: ThresholdGroup<Id>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Protocol1Message(u64);

impl<SP: SessionParameters> Protocol<SP> for Protocol1 {
    type Class = Opq;
    type SharedData = Protocol1SharedData<SP::Verifier>;
    type PrivateData = ();
    type Output = u64;

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.party_group.ids().clone()
    }

    fn make_secret_inputs(_private_data: &Self::PrivateData) -> SecretInputs {
        SecretInputs::new()
    }

    fn build(
        _context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
        let (message_x_out, message_x_in) = broadcast_message::<SP, Protocol1Message>("x");

        let p1 = public_input::<SP, u64>("p1", shared_data.p1);
        let my_x = compute_scalar_public("my_x", &p1, |p1| Ok(Protocol1Message(*p1)));
        let all_parties = &shared_data.party_group;
        let x_broadcasted = message_x_out.send(&my_x, all_parties.ids());
        let all_x = collect(&message_x_in.receive(), all_parties).when(&x_broadcasted)?;

        let p1_sum = compute_scalar_opaque("p1_sum", &all_x, |xs| {
            Ok(xs.values().map(|message| message.0).sum::<u64>())
        });

        // The sub-protocol uses the same message label and node names, but they are distinguished by the prefix.
        with_prefix("protocol2", || protocol2(&shared_data.party_group, &p1_sum))
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::{Protocol1, Protocol1SharedData};
    use crate::common::{ids, party_group, run_sessions};

    #[test]
    fn happy_path() {
        let shared_data = Protocol1SharedData {
            p1: 1,
            party_group: party_group(),
        };
        let reports = run_sessions::<Protocol1>(&shared_data, |_idx| (), &BTreeMap::new());

        // Every party gets `p1_sum = 3` from the first protocol, and the sum of those is 9.
        for id in &ids() {
            assert_eq!(reports[id].success_ref(), Some(&9), "{}", reports[id].outcome);
        }
    }
}
