use super::{
    constructors::{private_data_leaf, session_rng_leaf, shared_data_leaf},
    specific_nodes::{Node, SessionRng},
    typed_nodes::TConstant,
};
use crate::traits::{Protocol, SessionParameters};

/// The context a protocol graph is built in.
#[derive_where::derive_where(Debug)]
pub struct BuildContext<SP: SessionParameters, P: Protocol<SP> + ?Sized> {
    my_id: SP::Verifier,
    build_data: P::BuildData,
}

impl<SP: SessionParameters, P: Protocol<SP>> BuildContext<SP, P> {
    pub(crate) fn new(my_id: &SP::Verifier, shared_data: &P::SharedData) -> Self {
        let build_data = P::make_build_data(shared_data);
        Self {
            my_id: my_id.clone(),
            build_data,
        }
    }

    /// Returns the protocol build data.
    pub fn build_data(&self) -> &P::BuildData {
        &self.build_data
    }

    /// The ID of the party the graph is built for.
    ///
    /// Note that when evidence is verified, the graph is built for the party that reported the failure.
    pub fn my_id(&self) -> &SP::Verifier {
        &self.my_id
    }
}

/// The inputs of a protocol.
#[derive_where::derive_where(Debug)]
pub struct ProtocolInputs<SP: SessionParameters, P: Protocol<SP> + ?Sized> {
    rng: Node<SessionRng<SP>>,
    private_data: TConstant<SP, P::PrivateData>,
    shared_data: TConstant<SP, P::SharedData>,
}

impl<SP: SessionParameters, P: Protocol<SP>> ProtocolInputs<SP, P> {
    pub(crate) fn new() -> Self {
        Self {
            rng: session_rng_leaf(),
            private_data: private_data_leaf(),
            shared_data: shared_data_leaf(),
        }
    }

    /// Returns the node containing the protocol's private data.
    #[must_use]
    pub fn private(&self) -> &TConstant<SP, P::PrivateData> {
        &self.private_data
    }

    /// Returns the node containing the protocol's shared data.
    #[must_use]
    pub fn shared(&self) -> &TConstant<SP, P::SharedData> {
        &self.shared_data
    }

    /// Returns the node containing the session RNG.
    #[must_use]
    pub fn rng(&self) -> &Node<SessionRng<SP>> {
        &self.rng
    }
}
