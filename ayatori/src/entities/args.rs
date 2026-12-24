use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    sync::Arc,
    vec::Vec,
};

use super::{
    errors::RuntimeError,
    message::VerifiedValue,
    session_id::SessionId,
    specific_tags::FullName,
    value::{Erasable, SerdeAdapter, Value},
};
use crate::{traced_error::TraceableResult, traits::SessionParameters};

#[cfg(doc)]
use crate::protocol_author_api::{
    Collect, ComposableProtocol, ComputeMapping, ComputeScalar, MergeScalars, SerializeAndSignBC, SerializeAndSignDM,
    compute_forked_scalar, compute_forked_scalar_with_rng,
};

/// Arguments for the function in [`SerializeAndSignBC`] and [`SerializeAndSignDM`] nodes.
#[derive_where::derive_where(Debug)]
pub struct SerializeArgs<SP: SessionParameters> {
    signer: Arc<SP::Signer>,
    session_id: SessionId<SP>,
    message_name: FullName,
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    value: Value,
}

impl<SP: SessionParameters> SerializeArgs<SP> {
    pub(crate) fn new(
        signer: &Arc<SP::Signer>,
        session_id: &SessionId<SP>,
        message_name: FullName,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
        value: Value,
    ) -> Self {
        Self {
            signer: signer.clone(),
            session_id: session_id.clone(),
            message_name,
            serde_adapter,
            value,
        }
    }

    /// Returns the session signer.
    pub fn signer(&self) -> &SP::Signer {
        &self.signer
    }

    /// Returns the session ID.
    pub fn session_id(&self) -> &SessionId<SP> {
        &self.session_id
    }

    /// Returns the name of the protocol message that will contain the serialized value.
    pub fn message_name(&self) -> &FullName {
        &self.message_name
    }

    /// Returns the `serde` adapter that needs to be used to serialize the value.
    pub fn serde_adapter(&self) -> &SerdeAdapter<SP::WireFormat> {
        &self.serde_adapter
    }

    pub(crate) fn value(&self) -> &Value {
        &self.value
    }
}

#[derive_where::derive_where(Debug)]
pub struct DeserializeArgs<SP: SessionParameters> {
    serde_adapter: SerdeAdapter<SP::WireFormat>,
    value: Value,
    expected_senders: BTreeSet<SP::Verifier>,
}

impl<SP: SessionParameters> DeserializeArgs<SP> {
    pub(crate) fn new(
        expected_senders: &BTreeSet<SP::Verifier>,
        serde_adapter: SerdeAdapter<SP::WireFormat>,
        value: Value,
    ) -> Self {
        Self {
            serde_adapter,
            value,
            expected_senders: expected_senders.clone(),
        }
    }

    pub fn expected_senders(&self) -> &BTreeSet<SP::Verifier> {
        &self.expected_senders
    }

    pub fn serde_adapter(&self) -> &SerdeAdapter<SP::WireFormat> {
        &self.serde_adapter
    }

    pub(crate) fn verified_value(&self) -> Result<&VerifiedValue<SP>, RuntimeError> {
        self.value
            .downcast_ref::<VerifiedValue<SP>>()
            .or_with_context(|| "Failed to downcast a `VerifiedValue`".into())
    }
}

/// Arguments for the function in a [`ComputeScalar`] or a [`ComputeMapping`] node,
/// in the order they were given when the node was created.
#[derive_where::derive_where(Debug)]
pub struct Args<SP: SessionParameters> {
    session_id: SessionId<SP>,
    my_id: SP::Verifier,
    values: Vec<Value>,
}

impl<SP: SessionParameters> Args<SP> {
    pub(crate) fn new(session_id: &SessionId<SP>, my_id: &SP::Verifier, values: Vec<Value>) -> Self {
        Self {
            session_id: session_id.clone(),
            my_id: my_id.clone(),
            values,
        }
    }

    /// Returns the ID for the party performing the computation.
    pub fn my_id(&self) -> &SP::Verifier {
        &self.my_id
    }

    /// Returns the session ID.
    pub fn session_id(&self) -> &SessionId<SP> {
        &self.session_id
    }

    /// Returns the number of arguments.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if the computation has no arguments.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub(crate) fn get_value(&self, index: usize) -> Result<&Value, RuntimeError> {
        self.values.get(index).ok_or_else(|| {
            RuntimeError::new(format!(
                "Argument {index} is not present in the Args (have {})",
                self.values.len()
            ))
        })
    }

    /// Returns the value of the argument at position `index` in the argument list
    /// declared for this computation during [`ComposableProtocol::build`].
    ///
    /// Fails if `index` is out of range, or the type of the stored value is not `T`.
    pub fn get<T: Erasable>(&self, index: usize) -> Result<&T, RuntimeError> {
        self.get_value(index)?
            .downcast_ref::<T>()
            .or_with_context(|| format!("Failed to downcast the argument {index}"))
    }

    /// Returns the value of the argument at position `index` in the argument list
    /// declared for this computation during [`ComposableProtocol::build`].
    ///
    /// Intended to be used only for arguments that are [`Collect`] nodes.
    /// Fails if `index` is out of range, or the stored value was not collected
    /// from a mapping of values of type `T`.
    pub fn get_map<T: Clone + Erasable>(&self, index: usize) -> Result<BTreeMap<&SP::Verifier, &T>, RuntimeError> {
        let value_map = self.get::<BTreeMap<SP::Verifier, Value>>(index)?;
        value_map
            .iter()
            .map(|(id, value)| {
                value
                    .downcast_ref::<T>()
                    .map(|value_ref| (id, value_ref))
                    .or_with_context(|| {
                        format!("Failed to downcast the element `{id:?}` of the mapping argument {index}")
                    })
            })
            .collect()
    }

    /// Returns the value of the argument at position `index` in the argument list
    /// declared for this computation during [`ComposableProtocol::build`].
    ///
    /// Intended to be used only for arguments that are [`MergeScalars`] nodes.
    /// Fails if `index` is out of range, or the stored value was not merged
    /// from values of type `L` and `R`.
    pub fn get_merged<L: Clone + Erasable, R: Clone + Erasable>(
        &self,
        index: usize,
    ) -> Result<OneOrBoth<&L, &R>, RuntimeError> {
        Ok(match self.get::<OneOrBoth<Value, Value>>(index)? {
            OneOrBoth::Left(left) => {
                OneOrBoth::Left(left.downcast_ref::<L>().or_with_context(|| {
                    format!("Failed to downcast the left variant of the merged argument {index}")
                })?)
            }
            OneOrBoth::Right(right) => {
                OneOrBoth::Right(right.downcast_ref::<R>().or_with_context(|| {
                    format!("Failed to downcast the right variant of the merged argument {index}")
                })?)
            }
            OneOrBoth::Both { left, right } => {
                let left = left.downcast_ref::<L>().or_with_context(|| {
                    format!("Failed to downcast the left variant of the merged argument {index}")
                })?;
                let right = right.downcast_ref::<R>().or_with_context(|| {
                    format!("Failed to downcast the right variant of the merged argument {index}")
                })?;
                OneOrBoth::Both { left, right }
            }
        })
    }
}

/// A type used as the return value of functions in fork nodes
/// (see [`compute_forked_scalar`] and [`compute_forked_scalar_with_rng`]).
#[derive(Debug)]
pub enum OneOrBoth<L, R> {
    /// Only the first option is returned and stored.
    Left(L),
    /// Only the second option is returned and stored.
    Right(R),
    /// Both options are returned and stored.
    Both {
        /// First option.
        left: L,
        /// Second option.
        right: R,
    },
}
