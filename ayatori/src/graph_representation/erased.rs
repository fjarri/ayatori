//! Type-erased function storage, and the extraction of typed arguments from erased values.
//!
//! User functions receive their arguments as typed references, e.g. for arguments `(&a, &b)`
//! with `a: Node<Pub, Scalar<SP, u32>>`, `b: Node<Pub, Scalar<SP, String>>`, the function takes `(&u32, &String)`.
//! A mapping argument of a mapping function is passed as a reference to the entry being computed.
//! The exception is an RNG node: for it, the function receives a fresh `SP::Rng` by value,
//! derived for that specific call.
//! Internally the function is wrapped into one taking a list of erased values in the same order.
//!
//! This module only depends on [`entities`](super::entities): it knows nothing about nodes.

use alloc::{format, string::String, sync::Arc};
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    slice,
};

use derive_where::derive_where;
use signature::{
    digest::{FixedOutput, OutputSizeUser, Update},
    rand_core::{SeedableRng, TryRng},
};

use super::entities::{
    Either, Erasable, MaybeAttributableError, NonAdversarialError, RuntimeError, SenderError, SessionParameters,
    ThirdPartyError, UnattributableFailure, Value, WireFormat,
};

/// Sealed supertraits of the extraction traits (see `super::sealed` for the rationale).
pub(crate) mod sealed {
    use super::{CallContext, RuntimeError, SessionParameters, Value};

    pub trait ExtractArg<SP: SessionParameters>: 'static {
        /// What the user function receives for this argument.
        type Ref<'a>;

        fn extract<'a>(value: &'a Value, context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError>;
    }

    pub trait ExtractArgs<SP: SessionParameters>: 'static {
        /// What the user function receives.
        type Refs<'a>;

        fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError>;
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Erased functions
// ---------------------------------------------------------------------------------------------------------------------

type ErasedScalarFn<SP, E> = Arc<dyn Fn(&[Value], &CallContext<SP>) -> Result<Value, E> + Send + Sync>;

type ErasedMappingFn<SP, E> =
    Arc<dyn Fn(&<SP as SessionParameters>::Verifier, &[Value], &CallContext<SP>) -> Result<Value, E> + Send + Sync>;

/// A scalar function of one of the kinds from the formalism.
#[derive_where(Clone)]
pub(crate) enum ScalarFunction<SP: SessionParameters> {
    /// `sf-inf`
    Infallible(ErasedScalarFn<SP, NonAdversarialError>),
    /// `sf-a`
    Attributable(ErasedScalarFn<SP, MaybeAttributableError<ThirdPartyError<SP>>>),
    /// `sf-u`
    Unattributable(ErasedScalarFn<SP, UnattributableFailure>),
}

impl<SP: SessionParameters> Debug for ScalarFunction<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Infallible(_) => "sf-inf",
            Self::Attributable(_) => "sf-a",
            Self::Unattributable(_) => "sf-u",
        };
        write!(f, "{kind}")
    }
}

/// A mapping function of one of the kinds from the formalism.
#[derive_where(Clone)]
pub(crate) enum MappingFunction<SP: SessionParameters> {
    /// `mf-inf`
    Infallible(ErasedMappingFn<SP, NonAdversarialError>),
    /// `mf-a` with arguments of class `prov` or stronger: a failure is blamed on the party
    /// whose entry is being computed, and the evidence can be produced by tracing the arguments back
    /// to that party's messages.
    ///
    /// The class only exists at the type level, so the constructor records it by choosing this variant.
    Provable(ErasedMappingFn<SP, MaybeAttributableError<SenderError>>),
    /// `mf-a` with arguments of class `att`: a failure is blamed on the party
    /// whose entry is being computed, but no evidence can be produced.
    Attributable(ErasedMappingFn<SP, MaybeAttributableError<SenderError>>),
    /// `mf-u`
    Unattributable(ErasedMappingFn<SP, UnattributableFailure>),
}

impl<SP: SessionParameters> Debug for MappingFunction<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Infallible(_) => "mf-inf",
            Self::Provable(_) => "mf-a (provable)",
            Self::Attributable(_) => "mf-a",
            Self::Unattributable(_) => "mf-u",
        };
        write!(f, "{kind}")
    }
}

pub(crate) fn erase_scalar_fn<SP, A, R, E, F>(function: F) -> ErasedScalarFn<SP, E>
where
    SP: SessionParameters,
    A: sealed::ExtractArgs<SP>,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(<A as sealed::ExtractArgs<SP>>::Refs<'a>) -> Result<R, E>,
{
    Arc::new(move |values: &[Value], context: &CallContext<SP>| {
        function(<A as sealed::ExtractArgs<SP>>::extract(values, context)?).map(Value::new)
    })
}

/// Erases a fork function; the resulting value is `Either<Value, Value>`.
pub(crate) fn erase_fork_fn<SP, A, L, R, E, F>(function: F) -> ErasedScalarFn<SP, E>
where
    SP: SessionParameters,
    A: sealed::ExtractArgs<SP>,
    L: Erasable,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(<A as sealed::ExtractArgs<SP>>::Refs<'a>) -> Result<Either<L, R>, E>,
{
    Arc::new(move |values: &[Value], context: &CallContext<SP>| {
        let result = match function(<A as sealed::ExtractArgs<SP>>::extract(values, context)?)? {
            Either::Left(value) => Either::<Value, Value>::Left(Value::new(value)),
            Either::Right(value) => Either::Right(Value::new(value)),
        };
        Ok(Value::new(result))
    })
}

pub(crate) fn erase_mapping_fn<SP, A, R, E, F>(function: F) -> ErasedMappingFn<SP, E>
where
    SP: SessionParameters,
    A: sealed::ExtractArgs<SP>,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(&'a SP::Verifier, <A as sealed::ExtractArgs<SP>>::Refs<'a>) -> Result<R, E>,
{
    Arc::new(move |id: &SP::Verifier, values: &[Value], context: &CallContext<SP>| {
        function(id, <A as sealed::ExtractArgs<SP>>::extract(values, context)?).map(Value::new)
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// Extracting typed values
// ---------------------------------------------------------------------------------------------------------------------

/// The context of a single function call.
///
/// Used to derive per-call values from the stored ones (currently, a fresh RNG for every call).
///
/// Like `NodeRef`, it appears in sealed trait signatures, so it has to be `pub`
/// (otherwise `private_interfaces` fires), but it is not re-exported, so users cannot name it,
/// and its fields are crate-private.
#[derive_where(Debug, Clone)]
pub struct CallContext<SP: SessionParameters> {
    /// The slot name of the node being computed.
    pub(crate) slot: String,
    /// The ID of the entry being computed, for mapping functions.
    pub(crate) entry: Option<SP::Verifier>,
}

/// A single argument passed as a reference to the stored value of type `T`
/// (for a mapping argument of a mapping function, the entry being computed).
#[derive(Debug)]
pub struct ByRef<T>(PhantomData<fn() -> T>);

impl<SP: SessionParameters, T: Erasable> sealed::ExtractArg<SP> for ByRef<T> {
    type Ref<'a> = &'a T;

    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<&'a T, RuntimeError> {
        value.downcast_ref::<T>()
    }
}

/// A single argument passed as a fresh RNG, derived for this call from the RNG source stored in the RNG node.
#[derive(Debug, Clone, Copy)]
pub struct FreshRng;

impl<SP: SessionParameters> sealed::ExtractArg<SP> for FreshRng {
    type Ref<'a> = SP::Rng;

    fn extract(value: &Value, context: &CallContext<SP>) -> Result<SP::Rng, RuntimeError> {
        value.downcast_ref::<RngSource<SP>>()?.derive(context)
    }
}

/// A `'static` description of argument types: what the user function receives,
/// as given by [`FnArgs::Types`](super::FnArgs::Types).
///
/// Kept separate from the argument tuples themselves (which hold references to nodes)
/// so that it can be captured in the `'static` erased function.
///
/// The extraction itself is in the sealed supertrait, which also holds the actual definition of `Refs`;
/// this trait is implemented for all its implementors, with the same `Refs`, so that it can be named by users.
pub trait ExtractArgs<SP: SessionParameters>: sealed::ExtractArgs<SP> {
    /// What the user function receives.
    type Refs<'a>;
}

impl<SP: SessionParameters, A: sealed::ExtractArgs<SP>> ExtractArgs<SP> for A {
    type Refs<'a> = <A as sealed::ExtractArgs<SP>>::Refs<'a>;
}

/// Argument types for a single argument passed without a tuple.
#[derive(Debug)]
pub struct Single<X>(PhantomData<fn() -> X>);

impl<SP: SessionParameters, X: sealed::ExtractArg<SP>> sealed::ExtractArgs<SP> for Single<X> {
    type Refs<'a> = X::Ref<'a>;

    fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<X::Ref<'a>, RuntimeError> {
        let mut iter = values.iter();
        let result = next_arg::<SP, X>(&mut iter, context)?;
        ensure_exhausted(iter)?;
        Ok(result)
    }
}

impl<SP: SessionParameters> sealed::ExtractArgs<SP> for () {
    type Refs<'a> = ();

    fn extract(values: &[Value], _context: &CallContext<SP>) -> Result<(), RuntimeError> {
        ensure_exhausted(values.iter())
    }
}

fn next_arg<'a, SP: SessionParameters, X: sealed::ExtractArg<SP>>(
    iter: &mut slice::Iter<'a, Value>,
    context: &CallContext<SP>,
) -> Result<X::Ref<'a>, RuntimeError> {
    X::extract(
        iter.next().ok_or_else(|| RuntimeError::new("Not enough arguments"))?,
        context,
    )
}

fn ensure_exhausted(mut iter: slice::Iter<'_, Value>) -> Result<(), RuntimeError> {
    match iter.next() {
        None => Ok(()),
        Some(_) => Err(RuntimeError::new("Too many arguments")),
    }
}

macro_rules! impl_extract_args {
    ($($ty:ident),+) => {
        impl<SP: SessionParameters, $($ty: sealed::ExtractArg<SP>),+> sealed::ExtractArgs<SP> for ($($ty,)+) {
            type Refs<'a> = ($($ty::Ref<'a>,)+);

            fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError> {
                let mut iter = values.iter();
                let result = ($(next_arg::<SP, $ty>(&mut iter, context)?,)+);
                ensure_exhausted(iter)?;
                Ok(result)
            }
        }
    };
}

impl_extract_args!(A1);
impl_extract_args!(A1, A2);
impl_extract_args!(A1, A2, A3);
impl_extract_args!(A1, A2, A3, A4);
impl_extract_args!(A1, A2, A3, A4, A5);
impl_extract_args!(A1, A2, A3, A4, A5, A6);
impl_extract_args!(A1, A2, A3, A4, A5, A6, A7);
impl_extract_args!(A1, A2, A3, A4, A5, A6, A7, A8);

// ---------------------------------------------------------------------------------------------------------------------
// RNG source
// ---------------------------------------------------------------------------------------------------------------------

/// The stored value of an [`Rng`](super::Rng) node: derives independent RNGs for individual function calls.
#[derive_where(Clone)]
pub(crate) struct RngSource<SP: SessionParameters> {
    seed: [u8; 32],
    phantom: PhantomData<fn() -> SP>,
}

impl<SP: SessionParameters> RngSource<SP> {
    /// Creates a new source with a master seed taken from `rng`.
    pub(crate) fn new(rng: &mut SP::Rng) -> Result<Self, RuntimeError> {
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed)
            .map_err(|err| RuntimeError::new(format!("Failed to invoke the RNG: {err}")))?;
        Ok(Self {
            seed,
            phantom: PhantomData,
        })
    }

    /// Derives an RNG for the call described by `context`.
    ///
    /// The derivation is deterministic (a hash of the master seed, the call's slot name and entry ID),
    /// so the results do not depend on the order in which the calls are executed.
    pub(crate) fn derive(&self, context: &CallContext<SP>) -> Result<SP::Rng, RuntimeError> {
        let entry = context.entry.as_ref().map(SP::WireFormat::serialize).transpose()?;

        let mut seed = <SP::Rng as SeedableRng>::Seed::default();
        let output_size = <SP::Digest as OutputSizeUser>::output_size().max(1);
        for (counter, chunk) in seed.as_mut().chunks_mut(output_size).enumerate() {
            let mut digest = SP::Digest::default();
            update_with_length(&mut digest, b"ayatori-rng-v1");
            update_with_length(&mut digest, &self.seed);
            update_with_length(&mut digest, context.slot.as_bytes());
            match &entry {
                None => digest.update(&[0]),
                Some(entry) => {
                    digest.update(&[1]);
                    update_with_length(&mut digest, entry);
                }
            }
            let counter = u64::try_from(counter).map_err(|_| RuntimeError::new("RNG seed is too long"))?;
            digest.update(&counter.to_be_bytes());
            let output = digest.finalize_fixed();
            for (dst, src) in chunk.iter_mut().zip(output.iter()) {
                *dst = *src;
            }
        }

        Ok(SP::Rng::from_seed(seed))
    }
}

fn update_with_length(digest: &mut impl Update, data: &[u8]) {
    // `usize` is at most 64 bits on all supported platforms.
    let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
    digest.update(&length.to_be_bytes());
    digest.update(data);
}

impl<SP: SessionParameters> Debug for RngSource<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RngSource")
    }
}
