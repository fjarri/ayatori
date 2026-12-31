use alloc::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use ayatori::protocol_author_api::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Protocol2Message(u64);

fn make_protocol2_value(p2: (&u64,)) -> Result<Protocol2Message, UnattributableError> {
    Ok(Protocol2Message(*p2.0))
}

fn make_protocol2_output<SP: SessionParameters>(
    xs: (BTreeMap<&SP::Verifier, &Protocol2Message>,),
) -> Result<u64, UnattributableError> {
    Ok(xs.0.values().map(|message| message.0).sum())
}

fn nested_protocol<SP: SessionParameters>(
    build_data: &ThresholdGroup<SP::Verifier>,
    input: (&TComputeScalar<SP, u64>,),
) -> Result<TComputeScalar<SP, u64>, RuntimeError> {
    let (message_x_out, message_x_in) = broadcast_message::<_, Protocol2Message>("x");

    let all_parties = build_data;
    let (p2,) = input;

    // TODO: is it possible to elide `<SP>` here?
    let my_x = compute_scalar_typed("my_x", (p2,), make_protocol2_value);
    let x_broadcasted = message_x_out.send(&my_x, all_parties.ids());
    let x = message_x_in.receive();
    let all_x = collect(&x, all_parties);
    let output = compute_scalar_typed("output", (&all_x,), make_protocol2_output::<SP>).with_dependency(&x_broadcasted);
    Ok(output)
}

#[derive(Debug)]
pub struct Protocol1;

#[derive_where::derive_where(Debug, Clone)]
pub struct Protocol1SharedData<SP: SessionParameters> {
    p1: u64,
    party_group: ThresholdGroup<SP::Verifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Protocol1Message(u64);

fn make_protocol1_value<SP: SessionParameters>(args: &Args<SP>) -> Result<Protocol1Message, UnattributableError> {
    let p1 = args.get::<Protocol1SharedData<SP>>(0)?.p1;
    Ok(Protocol1Message(p1))
}

fn make_protocol1_output<SP: SessionParameters>(args: &Args<SP>) -> Result<u64, UnattributableError> {
    let xs = args.get_map::<Protocol1Message>(0)?;
    Ok(xs.values().map(|message| message.0).sum())
}

impl<SP: SessionParameters> Protocol<SP> for Protocol1 {
    type PrivateData = ();
    type SharedData = Protocol1SharedData<SP>;
    type BuildData = ThresholdGroup<SP::Verifier>;
    type OutputNode = TComputeScalar<SP, u64>;

    fn make_build_data(shared_data: &Self::SharedData) -> Self::BuildData {
        shared_data.party_group.clone()
    }

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.party_group.ids().clone()
    }

    fn build(
        context: &BuildContext<SP, Self>,
        inputs: ProtocolInputs<SP, Self>,
    ) -> Result<Self::OutputNode, RuntimeError> {
        let (message_x_out, message_x_in) = broadcast_message::<_, Protocol1Message>("x");

        let all_parties = context.build_data();

        let my_x = compute_scalar("my_x", make_protocol1_value, (inputs.shared(),));
        let x_broadcasted = message_x_out.send(&my_x, all_parties.ids());
        let x = message_x_in.receive();
        let all_x = collect(&x, all_parties);

        let p1_sum = compute_scalar("p1_sum", make_protocol1_output, (&all_x,)).with_dependency(&x_broadcasted);

        call_protocol("protocol2", nested_protocol, context.build_data(), (&p1_sum,))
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

    use super::{Protocol1, Protocol1SharedData};

    #[test]
    fn happy_path() {
        let signers = (1..4).map(TestSigner::new).collect::<Vec<_>>();
        let ids = signers.iter().map(Keypair::verifying_key).collect::<Vec<_>>();
        let shared_data = Protocol1SharedData {
            p1: 1,
            party_group: ThresholdGroup::new(&ids.iter().cloned().collect()),
        };

        let mut rng = ChaCha8Rng::seed_from_u64(123);
        let session_id = SessionId::random(&mut rng).unwrap();

        let sessions = signers
            .into_iter()
            .map(|signer| {
                Session::<TestSessionParams<BinaryFormat, ChaCha8Rng>, Protocol1>::new(
                    &mut rng,
                    session_id.clone(),
                    signer,
                    &(),
                    &shared_data,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let _results = run_sessions_sync(&mut rng, sessions).unwrap();
    }
}
