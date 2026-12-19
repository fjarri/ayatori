//! A fork with the result merged back.

use alloc::{collections::BTreeSet, string::String};

use ayatori::protocol_author_api::*;

#[derive(Debug)]
pub struct TestProtocol;

impl<SP: SessionParameters> Protocol<SP> for TestProtocol {
    type Class = Pub;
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
        _context: &BuildContext<SP>,
        _shared_data: &Self::SharedData,
    ) -> Result<Node<Pub, Scalar<SP, u64>>, RuntimeError> {
        let (my_x, my_y) =
            compute_fork_public::<SP, _, u64, String, _>(["x-or-y", "my_x", "my_y"], (), |()| Ok(Either::Left(1)))
                .outputs();
        let merged = merge(&my_x, &my_y)?;
        Ok(compute_scalar_public("output", &merged, |merged| match merged.get() {
            Either::Left(value) => Ok(*value),
            Either::Right(_) => Err(RuntimeError::new("Expected only the left value").into()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::TestProtocol;
    use crate::common::{ids, party_group, run_sessions};

    #[test]
    fn happy_path() {
        let ids = ids();
        let reports = run_sessions::<TestProtocol>(&party_group(), |_idx| (), &BTreeMap::new());

        for id in &ids {
            assert_eq!(reports[id].success_ref().unwrap(), &1);
        }
    }
}
