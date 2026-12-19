//! Helpers shared by the tests.

use alloc::{collections::BTreeMap, vec::Vec};

use ayatori::{
    dev::{BinaryFormat, Replacement, TestSessionParams, TestSigner, TestVerifier, run_sessions_sync},
    protocol_author_api::Protocol,
    protocol_user_api::{Session, SessionId, SessionReport, ThresholdGroup},
    signature::{Keypair, rand_core::SeedableRng},
};
use rand_chacha::ChaCha8Rng;

pub type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

/// The signers of the parties taking part in the tests.
pub fn signers() -> Vec<TestSigner> {
    (1..4).map(TestSigner::new).collect()
}

/// The IDs of the parties, in the same order as [`signers`].
pub fn ids() -> Vec<TestVerifier> {
    signers().iter().map(Keypair::verifying_key).collect()
}

/// The group consisting of all the parties.
pub fn party_group() -> ThresholdGroup<TestVerifier> {
    ThresholdGroup::new(&ids().into_iter().collect())
}

/// Runs a session for every party (the private data is given by its index in [`signers`]),
/// using the replacements given for some of the parties (again, by index).
pub fn run_sessions<P: Protocol<SP>>(
    shared_data: &P::SharedData,
    private_data: impl Fn(usize) -> P::PrivateData,
    replacements: &BTreeMap<usize, Vec<Replacement<SP>>>,
) -> BTreeMap<TestVerifier, SessionReport<SP, P>> {
    let mut rng = ChaCha8Rng::seed_from_u64(123);
    let session_id = SessionId::random(&mut rng).unwrap();

    let sessions = signers()
        .into_iter()
        .enumerate()
        .map(|(idx, signer)| {
            let replacements = replacements
                .get(&idx)
                .map(|replacements| replacements.iter().collect::<Vec<_>>())
                .unwrap_or_default();
            Session::<SP, P>::new_with_replacements(
                &mut rng,
                session_id.clone(),
                signer,
                &private_data(idx),
                shared_data,
                &replacements,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    run_sessions_sync(&mut rng, sessions).unwrap().reports
}
