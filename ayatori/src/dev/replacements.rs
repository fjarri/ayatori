use alloc::{format, sync::Arc};
use core::fmt::{self, Debug};

use crate::{
    entities::{
        AnyTag, Args, ComputedMappingTag, ComputedScalarTag, Erasable, FullName, LocalSignedBCTag, LocalSignedDMTag,
        MaybeAttributableError, RuntimeError, SerializeAndSignBCFunction, SerializeAndSignDMFunction, SerializeArgs,
        SignedValue, SimpleMappingFunction, SimpleScalarFunction, TUnattributableScalarFunction,
        ThirdPartyAttributableMappingFunction, ThirdPartyError, UnattributableError, UnattributableMappingFunction,
        Value,
    },
    graph_representation::{
        AnyNode, CallContext, ComputeMappingKind, ComputeScalarKind, GeneralizedNode, OutputNode, ShallowClone,
    },
    traced_error::TraceableResult,
    traits::SessionParameters,
};

#[cfg(doc)]
use crate::{
    protocol_author_api::{SendBC, SendDM, compute_mapping, compute_mapping_third_party_fallible, compute_scalar},
    protocol_user_api::Session,
};

/// Defines a replacement of a node in a protocol graph.
///
/// Used for testing purposes, see [`Session::new_with_replacements`].
#[derive_where::derive_where(Clone)]
pub struct Replacement<SP: SessionParameters> {
    tag: AnyTag,
    kind: ReplacementEnum<SP>,
}

impl<SP: SessionParameters> Debug for Replacement<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Replacement function for `{}`", self.tag)
    }
}

#[derive_where::derive_where(Clone)]
#[expect(clippy::type_complexity)]
enum ReplacementEnum<SP: SessionParameters> {
    ComputeScalar {
        function: Arc<dyn Fn(Value, &[Value], &CallContext<SP>) -> Result<Value, UnattributableError> + Send + Sync>,
    },
    ComputeMapping {
        function: Arc<dyn Fn(Value, &SP::Verifier, &Args<SP>) -> Result<Value, UnattributableError> + Send + Sync>,
    },
    ComputeMappingThirdPartyAttributable {
        function: Arc<
            dyn Fn(
                    Result<Value, MaybeAttributableError<ThirdPartyError<SP>>>,
                    &SP::Verifier,
                    &Args<SP>,
                ) -> Result<Value, MaybeAttributableError<ThirdPartyError<SP>>>
                + Send
                + Sync,
        >,
    },
    SerializeAndSignBC {
        function: Arc<dyn Fn(&mut SP::Rng, Value, &SerializeArgs<SP>) -> Result<Value, RuntimeError> + Send + Sync>,
    },
    SerializeAndSignDM {
        function: Arc<
            dyn Fn(&mut SP::Rng, Value, &SP::Verifier, &SerializeArgs<SP>) -> Result<Value, RuntimeError> + Send + Sync,
        >,
    },
}

impl<SP: SessionParameters> Replacement<SP> {
    /// Replaces a [`compute_scalar`] node.
    // TODO: we need typed replacements, with some runtime check that type_id of args match.
    #[expect(private_bounds)]
    pub fn compute_scalar<F, Ret>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        Ret: Erasable,
        F: 'static + Send + Sync + Fn(&Ret, &[Value], &CallContext<SP>) -> Result<Ret, UnattributableError>,
    {
        let tag = ComputedScalarTag::new_with_full_name(
            FullName::new_with_prefix(name)
                .or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))?,
        );
        Ok(Self {
            tag: tag.clone().into(),
            kind: ReplacementEnum::ComputeScalar {
                function: Arc::new(move |value, args, context| {
                    let typed_value = value
                        .downcast_ref::<Ret>()
                        .or_with_context(|| format!("Failed to downcast the result of the node `{tag}`"))?;
                    let typed_result = function(typed_value, args, context)?;
                    Ok(Value::new(typed_result))
                }),
            },
        })
    }

    /// Replaces a [`compute_mapping`] node.
    pub fn compute_mapping<F, Ret>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        Ret: Erasable,
        F: 'static + Send + Sync + Fn(&Ret, &SP::Verifier, &Args<SP>) -> Result<Ret, UnattributableError>,
    {
        let tag = ComputedMappingTag::new_with_full_name(
            FullName::new_with_prefix(name)
                .or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))?,
        );
        Ok(Self {
            tag: tag.clone().into(),
            kind: ReplacementEnum::ComputeMapping {
                function: Arc::new(move |value, id, args| {
                    let typed_value = value
                        .downcast_ref::<Ret>()
                        .or_with_context(|| format!("Failed to downcast the result of the node `{tag}`"))?;
                    let typed_result = function(typed_value, id, args)?;
                    Ok(Value::new(typed_result))
                }),
            },
        })
    }

    /// Replaces a [`compute_mapping_third_party_fallible`] node.
    pub fn compute_mapping_third_party_fallible<F, Ret>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        Ret: Erasable,
        F: 'static
            + Send
            + Sync
            + Fn(
                Result<&Ret, MaybeAttributableError<ThirdPartyError<SP>>>,
                &SP::Verifier,
                &Args<SP>,
            ) -> Result<Ret, MaybeAttributableError<ThirdPartyError<SP>>>,
    {
        let tag = ComputedMappingTag::new_with_full_name(
            FullName::new_with_prefix(name)
                .or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))?,
        );
        Ok(Self {
            tag: tag.into(),
            kind: ReplacementEnum::ComputeMappingThirdPartyAttributable {
                function: Arc::new(move |maybe_value, id, args| {
                    let typed_value = maybe_value
                        .as_ref()
                        .map_err(Clone::clone)
                        .and_then(|value| value.downcast_ref::<Ret>().map_err(MaybeAttributableError::from));
                    let typed_result = function(typed_value, id, args)?;
                    Ok(Value::new(typed_result))
                }),
            },
        })
    }

    /// Replaces the serialize-and-check part of a [`SendBC`] node.
    pub fn serialize_and_check_bc<F>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        F: 'static
            + Send
            + Sync
            + Fn(&mut SP::Rng, &SignedValue<SP>, &SerializeArgs<SP>) -> Result<SignedValue<SP>, RuntimeError>,
    {
        let tag = LocalSignedBCTag::new_with_full_name(
            FullName::new_with_prefix(name)
                .or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))?,
        );
        Ok(Self {
            tag: tag.clone().into(),
            kind: ReplacementEnum::SerializeAndSignBC {
                function: Arc::new(move |rng, orig_value, args| {
                    let typed_value = orig_value
                        .downcast_ref::<SignedValue<SP>>()
                        .or_with_context(|| format!("Failed to downcast the result of the node `{tag}`"))?;
                    let typed_result = function(rng, typed_value, args)?;
                    Ok(Value::new(typed_result))
                }),
            },
        })
    }

    /// Replaces the serialize-and-check part of a [`SendDM`] node.
    pub fn serialize_and_check_dm<F>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        F: 'static
            + Send
            + Sync
            + Fn(
                &mut SP::Rng,
                &SignedValue<SP>,
                &SP::Verifier,
                &SerializeArgs<SP>,
            ) -> Result<SignedValue<SP>, RuntimeError>,
    {
        let tag = LocalSignedDMTag::new_with_full_name(
            FullName::new_with_prefix(name)
                .or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))?,
        );
        Ok(Self {
            tag: tag.clone().into(),
            kind: ReplacementEnum::SerializeAndSignDM {
                function: Arc::new(move |rng, orig_value, destination, args| {
                    let typed_value = orig_value
                        .downcast_ref::<SignedValue<SP>>()
                        .or_with_context(|| format!("Failed to downcast the result of the node `{tag}`"))?;
                    let typed_result = function(rng, typed_value, destination, args)?;
                    Ok(Value::new(typed_result))
                }),
            },
        })
    }

    pub(crate) fn apply(&self, node: &OutputNode<SP>) -> Result<OutputNode<SP>, RuntimeError> {
        let subnode = AnyNode::from(node.get_strong_ref())
            .find_subnode(self.tag.as_ref())
            .ok_or_else(|| RuntimeError::new(format!("Failed to find subnode `{}` to replace", self.tag)))?;
        let new_subnode = match (&subnode, &self.kind) {
            (
                AnyNode::ComputeScalar(node),
                ReplacementEnum::ComputeScalar {
                    function: replacement_function,
                },
            ) => {
                let new_kind = if let ComputeScalarKind::Simple { function } = &node.as_ref().kind
                    && let SimpleScalarFunction::TUnattributable(orig_function) = function
                {
                    let orig_function = orig_function.clone();
                    let replacement_function = replacement_function.clone();
                    let new_function =
                        SimpleScalarFunction::TUnattributable(TUnattributableScalarFunction::new_with_name(
                            format!("[modified] {orig_function}"),
                            move |args, context| {
                                let orig_value = orig_function.call(args, context)?;
                                replacement_function(orig_value, args, context)
                            },
                        ));
                    ComputeScalarKind::Simple { function: new_function }
                } else {
                    return Err(RuntimeError::new(format!(
                        "Invalid function type in the subnode `{}` - expected unattributable scalar function",
                        self.tag
                    )));
                };

                AnyNode::from(node.get_strong_ref().mutated(|inner| {
                    let mut inner = inner.shallow_clone();
                    inner.kind = new_kind;
                    inner
                }))
            }
            (
                AnyNode::ComputeMapping(node),
                ReplacementEnum::ComputeMapping {
                    function: replacement_function,
                },
            ) => {
                let new_kind = if let ComputeMappingKind::Simple { function } = &node.as_ref().kind
                    && let SimpleMappingFunction::Unattributable(orig_function) = function
                {
                    let orig_function = orig_function.clone();
                    let replacement_function = replacement_function.clone();
                    let new_function =
                        SimpleMappingFunction::Unattributable(UnattributableMappingFunction::new_with_name(
                            format!("[modified] {orig_function}"),
                            move |id, args| {
                                let orig_value = orig_function.call(id, args)?;
                                replacement_function(orig_value, id, args)
                            },
                        ));
                    ComputeMappingKind::Simple { function: new_function }
                } else {
                    return Err(RuntimeError::new(format!(
                        "Invalid function type in the subnode `{}` - expected unattributable mapping function",
                        self.tag
                    )));
                };

                AnyNode::from(node.get_strong_ref().mutated(|inner| {
                    let mut inner = inner.shallow_clone();
                    inner.kind = new_kind;
                    inner
                }))
            }
            (
                AnyNode::ComputeMapping(node),
                ReplacementEnum::ComputeMappingThirdPartyAttributable {
                    function: replacement_function,
                },
            ) => {
                let new_kind = if let ComputeMappingKind::ThirdPartyAttributable {
                    function: orig_function,
                    verification,
                } = &node.as_ref().kind
                {
                    let orig_function = orig_function.clone();
                    let replacement_function = replacement_function.clone();
                    ComputeMappingKind::ThirdPartyAttributable {
                        function: ThirdPartyAttributableMappingFunction::new_with_name(
                            format!("[modified] {orig_function}"),
                            move |id, args| {
                                let orig_value = orig_function.call(id, args);
                                replacement_function(orig_value, id, args)
                            },
                        ),
                        verification: verification.clone(),
                    }
                } else {
                    return Err(RuntimeError::new(format!(
                        "Invalid function type in the subnode `{}` - expected third party attributable mapping function",
                        self.tag
                    )));
                };

                AnyNode::from(node.get_strong_ref().mutated(|inner| {
                    let mut inner = inner.shallow_clone();
                    inner.kind = new_kind;
                    inner
                }))
            }
            (
                AnyNode::SerializeAndSignBC(node),
                ReplacementEnum::SerializeAndSignBC {
                    function: replacement_function,
                },
            ) => {
                let function = node.as_ref().function.clone();
                let replacement_function = replacement_function.clone();
                let new_function = SerializeAndSignBCFunction::new(move |rng, args| {
                    let orig_value = function.call(rng, args)?;
                    replacement_function(rng, orig_value, args)
                });

                AnyNode::from(node.get_strong_ref().mutated(|inner| {
                    let mut inner = inner.shallow_clone();
                    inner.function = new_function;
                    inner
                }))
            }
            (
                AnyNode::SerializeAndSignDM(node),
                ReplacementEnum::SerializeAndSignDM {
                    function: replacement_function,
                },
            ) => {
                let function = node.as_ref().function.clone();
                let replacement_function = replacement_function.clone();
                let new_function = SerializeAndSignDMFunction::new(move |rng, destination, args| {
                    let orig_value = function.call(rng, destination, args)?;
                    replacement_function(rng, orig_value, destination, args)
                });

                AnyNode::from(node.get_strong_ref().mutated(|inner| {
                    let mut inner = inner.shallow_clone();
                    inner.function = new_function;
                    inner
                }))
            }
            _ => {
                return Err(RuntimeError::new(format!(
                    "The type of the subnode `{}` does not match the replacement type",
                    self.tag
                )));
            }
        };
        Ok(AnyNode::from(node.get_strong_ref())
            .with_replaced_subnode(&subnode, &new_subnode)
            .try_into()
            .expect("the root node type did not change"))
    }
}
