use alloc::{format, sync::Arc};
use core::fmt::{self, Debug};

use crate::{
    entities::{AnyTag, ComputedMappingTag, ComputedScalarTag, Erasable, FullName, RuntimeError, Value},
    flat_representation::Ruleset,
    graph_representation::{CallContext, MappingFunction, ScalarFunction},
    traced_error::TraceableResult,
    traits::SessionParameters,
};

#[cfg(doc)]
use crate::{
    protocol_author_api::{compute_mapping_public, compute_scalar_public, with_prefix},
    protocol_user_api::Session,
};

type ScalarReplacementFn = Arc<dyn Fn(Value) -> Result<Value, RuntimeError> + Send + Sync>;
type MappingReplacementFn<SP> =
    Arc<dyn Fn(&<SP as SessionParameters>::Verifier, Value) -> Result<Value, RuntimeError> + Send + Sync>;

/// Defines a replacement of a node's function in a protocol graph: the result of the original function
/// is passed through the given one.
///
/// Used for testing purposes (e.g. to simulate a malicious party), see [`Session::new_with_replacements`].
///
/// Only the result of a successful call can be replaced; failures of the original function are kept as they are.
#[derive_where::derive_where(Clone)]
pub struct Replacement<SP: SessionParameters> {
    tag: AnyTag,
    kind: ReplacementKind<SP>,
}

impl<SP: SessionParameters> Debug for Replacement<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "Replacement function for `{}`", self.tag)
    }
}

#[derive_where::derive_where(Clone)]
enum ReplacementKind<SP: SessionParameters> {
    Scalar(ScalarReplacementFn),
    Mapping(MappingReplacementFn<SP>),
}

fn typed_tag_name(name: &[&str]) -> Result<FullName, RuntimeError> {
    FullName::new_with_prefix(name).or_with_context(|| format!("Failed to create a tag from the name `{name:?}`"))
}

impl<SP: SessionParameters> Replacement<SP> {
    /// Replaces the result of a computed scalar node (e.g. created by [`compute_scalar_public`]).
    ///
    /// `name` is the node's name, preceded by the prefixes added with [`with_prefix`] (outermost first).
    pub fn compute_scalar<T, F>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        T: Erasable,
        F: 'static + Send + Sync + Fn(&T) -> Result<T, RuntimeError>,
    {
        let tag = ComputedScalarTag::from_full_name(typed_tag_name(name)?);
        let tag_copy = tag.clone();
        Ok(Self {
            tag: tag.into(),
            kind: ReplacementKind::Scalar(Arc::new(move |value| {
                let typed_value = value
                    .downcast_ref::<T>()
                    .or_with_context(|| format!("Failed to downcast the result of the node `{tag_copy}`"))?;
                function(typed_value).map(Value::new)
            })),
        })
    }

    /// Replaces the result of a computed mapping node (e.g. created by [`compute_mapping_public`]).
    ///
    /// `name` is the node's name, preceded by the prefixes added with [`with_prefix`] (outermost first).
    /// The function receives the ID of the entry being computed, and the original result for it.
    pub fn compute_mapping<T, F>(name: &[&str], function: F) -> Result<Self, RuntimeError>
    where
        T: Erasable,
        F: 'static + Send + Sync + Fn(&SP::Verifier, &T) -> Result<T, RuntimeError>,
    {
        let tag = ComputedMappingTag::from_full_name(typed_tag_name(name)?);
        let tag_copy = tag.clone();
        Ok(Self {
            tag: tag.into(),
            kind: ReplacementKind::Mapping(Arc::new(move |id, value| {
                let typed_value = value
                    .downcast_ref::<T>()
                    .or_with_context(|| format!("Failed to downcast the result of the node `{tag_copy}`"))?;
                function(id, typed_value).map(Value::new)
            })),
        })
    }

    pub(crate) fn apply(&self, ruleset: &mut Ruleset<SP>) -> Result<(), RuntimeError> {
        match (&self.tag, &self.kind) {
            (AnyTag::Scalar(tag), ReplacementKind::Scalar(replacement)) => {
                let tag = ComputedScalarTag::try_from(tag.clone())
                    .map_err(|_| RuntimeError::new(format!("`{tag}` is not a computed scalar")))?;
                ruleset.replace_scalar_function(&tag, |function| wrap_scalar(function, replacement.clone()))
            }
            (AnyTag::Mapping(tag), ReplacementKind::Mapping(replacement)) => {
                let tag = ComputedMappingTag::try_from(tag.clone())
                    .map_err(|_| RuntimeError::new(format!("`{tag}` is not a computed mapping")))?;
                ruleset.replace_mapping_function(&tag, |function| wrap_mapping(function, replacement.clone()))
            }
            _ => Err(RuntimeError::new(format!(
                "Mismatched replacement kind for `{}`",
                self.tag
            ))),
        }
    }
}

macro_rules! wrap_scalar_variant {
    ($variant:ident, $function:expr, $replacement:expr) => {{
        let function = $function;
        let replacement = $replacement;
        ScalarFunction::$variant(Arc::new(move |args: &[Value], context: &CallContext<SP>| {
            let result = function(args, context)?;
            Ok(replacement(result)?)
        }))
    }};
}

fn wrap_scalar<SP: SessionParameters>(
    function: ScalarFunction<SP>,
    replacement: ScalarReplacementFn,
) -> ScalarFunction<SP> {
    match function {
        ScalarFunction::Infallible(function) => wrap_scalar_variant!(Infallible, function, replacement),
        ScalarFunction::Attributable(function) => wrap_scalar_variant!(Attributable, function, replacement),
        ScalarFunction::Unattributable(function) => wrap_scalar_variant!(Unattributable, function, replacement),
    }
}

macro_rules! wrap_mapping_variant {
    ($variant:ident, $function:expr, $replacement:expr) => {{
        let function = $function;
        let replacement = $replacement;
        MappingFunction::$variant(Arc::new(
            move |id: &SP::Verifier, args: &[Value], context: &CallContext<SP>| {
                let result = function(id, args, context)?;
                Ok(replacement(id, result)?)
            },
        ))
    }};
}

fn wrap_mapping<SP: SessionParameters>(
    function: MappingFunction<SP>,
    replacement: MappingReplacementFn<SP>,
) -> MappingFunction<SP> {
    match function {
        MappingFunction::Infallible(function) => wrap_mapping_variant!(Infallible, function, replacement),
        MappingFunction::Provable(function) => wrap_mapping_variant!(Provable, function, replacement),
        MappingFunction::Attributable(function) => wrap_mapping_variant!(Attributable, function, replacement),
        MappingFunction::Unattributable(function) => wrap_mapping_variant!(Unattributable, function, replacement),
    }
}
