//! Every party splits a random zero into shares and sends them to the other parties, encrypted with a DH key.
//! The decrypted shares are checked against the public values `g^x` sent beforehand.
//!
//! A wrong share can be attributed to its sender, but not proven to a third party
//! without revealing the receiver's secret DH key.
//! Evidence with a secret reveal is not supported yet (see the TODO in the formalism chapter),
//! so for now the failure is only attributable.

use alloc::collections::{BTreeMap, BTreeSet};

use ayatori::{protocol_author_api::*, signature::rand_core::TryRng};

const MODULUS: u64 = 0x7fff_ffff;
const GENERATOR: u64 = 7;

fn modadd(x: u64, y: u64) -> u64 {
    (x + y) % MODULUS
}

fn modsub(x: u64, y: u64) -> u64 {
    (x + MODULUS - y) % MODULUS
}

fn modpow(x: u64, exp: u64) -> u64 {
    let mut base = x;
    let mut result = 1;
    let mut exp = exp;

    while exp > 0 {
        if exp & 1 == 1 {
            result = result * base % MODULUS;
        }
        base = base * base % MODULUS;
        exp >>= 1;
    }

    result
}

#[derive(Debug)]
pub struct TestProtocol;

fn random_value<SP: SessionParameters>(rng: &mut SP::Rng) -> Result<u64, NonAdversarialError> {
    let value = rng
        .try_next_u64()
        .map_err(|_| RuntimeError::new("Failed to sample a random value"))?;
    Ok(value % MODULUS)
}

/// Generates the shares of zero for all the parties (including ourselves).
fn gen_secrets<SP: SessionParameters>(
    mut rng: SP::Rng,
    all_parties: &BTreeSet<SP::Verifier>,
) -> Result<BTreeMap<SP::Verifier, u64>, NonAdversarialError> {
    let mut secrets = BTreeMap::new();
    let mut total = 0;
    for id in all_parties.iter().skip(1) {
        let value = random_value::<SP>(&mut rng)?;
        total = modadd(total, value);
        secrets.insert(id.clone(), value);
    }
    let first = all_parties
        .first()
        .ok_or_else(|| RuntimeError::new("The party group is empty"))?;
    secrets.insert(first.clone(), modsub(0, total));
    Ok(secrets)
}

fn get<'a, K: Ord, V>(map: &'a BTreeMap<K, V>, key: &K) -> Result<&'a V, NonAdversarialError> {
    map.get(key)
        .ok_or_else(|| RuntimeError::new("Missing map entry").into())
}

impl<SP: SessionParameters> Protocol<SP> for TestProtocol {
    type Class = Att;
    type SharedData = ThresholdGroup<SP::Verifier>;
    type PrivateData = ();
    type Output = BTreeMap<SP::Verifier, u64>;

    fn all_participants(shared_data: &Self::SharedData) -> BTreeSet<SP::Verifier> {
        shared_data.ids().clone()
    }

    fn make_secret_inputs(_private_data: &Self::PrivateData) -> SecretInputs {
        SecretInputs::new()
    }

    fn build(
        _context: &BuildContext<SP>,
        shared_data: &Self::SharedData,
    ) -> Result<Node<Att, Scalar<SP, Self::Output>>, RuntimeError> {
        let party_group = shared_data;
        let all_parties = party_group.ids().clone();

        let (message_x_out, message_x_in) = direct_message::<SP, u64>("X");
        let (message_y_out, message_y_in) = direct_message::<SP, u64>("Y");
        let (message_c_out, message_c_in) = direct_message::<SP, u64>("C");

        let rng = secret_rng::<SP>();

        // {x_i,[]}
        let my_x_map = compute_scalar_opaque("x_map", &rng, move |rng| gen_secrets::<SP>(rng, &all_parties));
        // x_i,[]
        let my_x = compute_mapping_opaque("x", &my_x_map, |id, x_map| Ok(*get(x_map, id)?));
        // y_i,[]
        let my_y = compute_mapping_opaque("y", &rng, |_id, mut rng| random_value::<SP>(&mut rng));

        // X_i,[]
        let my_x_cap = compute_mapping_opaque("X", &my_x, |_id, x| Ok(modpow(GENERATOR, *x)));
        // Y_i,[]
        let my_y_cap = compute_mapping_opaque("Y", &my_y, |_id, y| Ok(modpow(GENERATOR, *y)));

        let x_cap_sent = message_x_out.send(&my_x_cap, party_group.ids());
        let y_cap_sent = message_y_out.send(&my_y_cap, party_group.ids());

        let x_cap = message_x_in.receive(); // X_j,[]
        let y_cap = message_y_in.receive(); // Y_j,[]

        // for j: C_i,j = x_i,j + Y_j,i^(y_i,j)
        let my_c_cap = compute_mapping_opaque("C", (&my_x, &my_y, &y_cap), |_id, (x, y, y_cap)| {
            Ok(modadd(*x, modpow(*y_cap, *y)))
        });
        let c_cap_sent = message_c_out.send(&my_c_cap, party_group.ids());

        let c_cap = message_c_in.receive(); // C_j,i
        // x_j,i = C_j,i - Y_j,i^(y_i,j)
        let x_decrypted = compute_mapping_opaque("x_dec", (&c_cap, &my_y, &y_cap), |_id, (c_cap, y, y_cap)| {
            Ok(modsub(*c_cap, modpow(*y_cap, *y)))
        });

        // The check uses our secret `y_i,j`, so the failure is attributable, but not provable.
        let x_verified =
            compute_mapping_attributable("x_dec_correct", (&x_decrypted, &x_cap), |_id, (x_dec, x_cap)| {
                if *x_cap == modpow(GENERATOR, *x_dec) {
                    Ok(())
                } else {
                    Err(SenderError::new("For the decrypted x: g^x != X").into())
                }
            })
            .when(&x_cap_sent)?
            .when(&y_cap_sent)?
            .when(&c_cap_sent)?;

        let all_x_decrypted = collect(&x_decrypted, party_group);
        let all_x_verified = collect(&x_verified, party_group);

        compute_scalar_opaque("output", &all_x_decrypted, |xs| {
            Ok(xs.iter().map(|(id, x)| (id.clone(), *x)).collect::<BTreeMap<_, _>>())
        })
        .when(&all_x_verified)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use ayatori::dev::Replacement;

    use super::{TestProtocol, modadd};
    use crate::common::{ids, party_group, run_sessions};

    #[test]
    fn happy_path() {
        let ids = ids();
        let reports = run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::new());

        let x1 = reports[&ids[0]].success_ref().unwrap();
        let x2 = reports[&ids[1]].success_ref().unwrap();
        let x3 = reports[&ids[2]].success_ref().unwrap();

        // The shares generated by every party sum to zero.
        for id in &ids {
            assert_eq!(modadd(modadd(x1[id], x2[id]), x3[id]), 0);
        }
    }

    #[test]
    fn attributable_error() {
        let ids = ids();

        // The first party sends a wrong encrypted share to the second party.
        let id1 = ids[1];
        let replacement =
            Replacement::compute_mapping(&["C"], move |id, value: &u64| Ok(if id == &id1 { 0 } else { *value }))
                .unwrap();
        let reports =
            run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::from([(0, vec![replacement])]));

        assert!(reports[&ids[0]].success_ref().is_some());
        assert!(reports[&ids[0]].attributable_errors.is_empty());

        let report = &reports[&ids[1]];
        assert!(report.success_ref().is_none());
        assert!(report.provable_errors.is_empty());
        assert_eq!(report.attributable_errors.keys().collect::<Vec<_>>(), [&ids[0]]);

        assert!(reports[&ids[2]].success_ref().is_some());
        assert!(reports[&ids[2]].attributable_errors.is_empty());
    }
}
