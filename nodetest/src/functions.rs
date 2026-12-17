//! Typed positional function arguments and type-erased function storage.
//!
//! User functions receive their arguments as typed references, e.g. for arguments `(&a, &b)`
//! with `a: Public<Scalar<SP, u32>>`, `b: Public<Scalar<SP, String>>`, the function takes `(&u32, &String)`.
//! The exception is an RNG node: for it, the function receives a fresh `SP::Rng` by value,
//! derived for that specific call.
//! Internally the function is wrapped into one taking a list of erased values in the same order.
//!
//! Which node classes are accepted is determined by [`ScalarArgs<SP, C>`]: nodes of class `C` or any stronger one
//! (that is, arguments are implicitly cast to the required class).

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    slice,
};

use derive_where::derive_where;

use crate::{
    classes::{AtLeast, Class, Classified},
    entities::{
        Erasable, MaybeAttributableError, RuntimeError, SessionParameters, ThirdPartyError, UnattributableError,
        UnattributableFailure, Value,
    },
    nodes::{Rng, RngSource, Scalar, ScalarRef},
    sealed,
};

// ---------------------------------------------------------------------------------------------------------------------
// Erased functions
// ---------------------------------------------------------------------------------------------------------------------

type ErasedFn<E> = Arc<dyn Fn(&[Value], &CallContext) -> Result<Value, E> + Send + Sync>;

/// A scalar function of one of the kinds from the formalism.
#[derive_where(Clone)]
pub enum ScalarFunction<SP: SessionParameters> {
    /// `sf-inf`
    Infallible(ErasedFn<UnattributableError>),
    /// `sf-a`
    Attributable(ErasedFn<MaybeAttributableError<ThirdPartyError<SP>>>),
    /// `sf-u`
    Unattributable(ErasedFn<UnattributableFailure>),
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

pub(crate) fn erase_scalar_fn<A, R, E, F>(function: F) -> ErasedFn<E>
where
    A: ExtractArgs,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(A::Refs<'a>) -> Result<R, E>,
{
    Arc::new(move |values: &[Value], context: &CallContext| function(A::extract(values, context)?).map(Value::new))
}

// ---------------------------------------------------------------------------------------------------------------------
// Extracting typed values
// ---------------------------------------------------------------------------------------------------------------------

/// The context of a single function call.
///
/// Used to derive per-call values from the stored ones (currently, a fresh RNG for every call).
#[derive(Debug, Clone)]
pub struct CallContext {
    /// The slot name of the node being computed.
    pub(crate) slot: String,
    // TODO: the entry ID, for mapping functions.
}

/// How a single argument is passed to the user function.
pub trait ExtractArg: 'static {
    /// What the user function receives for this argument.
    type Ref<'a>;

    #[doc(hidden)]
    fn extract<'a>(value: &'a Value, context: &CallContext) -> Result<Self::Ref<'a>, RuntimeError>;
}

/// An argument passed as a reference to the stored value of type `T`.
#[derive(Debug)]
pub struct ByRef<T>(PhantomData<fn() -> T>);

impl<T: Erasable> ExtractArg for ByRef<T> {
    type Ref<'a> = &'a T;

    fn extract<'a>(value: &'a Value, _context: &CallContext) -> Result<Self::Ref<'a>, RuntimeError> {
        value.downcast_ref::<T>()
    }
}

/// An argument passed as a fresh RNG, derived for this call from the stored [`RngSource`].
#[derive(Debug)]
pub struct FreshRng<SP>(PhantomData<fn() -> SP>);

impl<SP: SessionParameters> ExtractArg for FreshRng<SP> {
    type Ref<'a> = SP::Rng;

    fn extract<'a>(value: &'a Value, context: &CallContext) -> Result<Self::Ref<'a>, RuntimeError> {
        value.downcast_ref::<RngSource<SP>>()?.derive(context)
    }
}

/// A `'static` description of argument types that can extract typed values from erased values.
///
/// Kept separate from the argument tuples themselves (which hold references to nodes)
/// so that it can be captured in the `'static` erased function.
pub trait ExtractArgs: 'static {
    /// What the user function receives.
    type Refs<'a>;

    #[doc(hidden)]
    fn extract<'a>(values: &'a [Value], context: &CallContext) -> Result<Self::Refs<'a>, RuntimeError>;
}

/// Argument types for a single argument passed without a tuple.
#[derive(Debug)]
pub struct Single<X>(PhantomData<fn() -> X>);

impl<X: ExtractArg> ExtractArgs for Single<X> {
    type Refs<'a> = X::Ref<'a>;

    fn extract<'a>(values: &'a [Value], context: &CallContext) -> Result<Self::Refs<'a>, RuntimeError> {
        let mut iter = values.iter();
        let result = next_arg::<X>(&mut iter, context)?;
        ensure_exhausted(iter)?;
        Ok(result)
    }
}

impl ExtractArgs for () {
    type Refs<'a> = ();

    fn extract<'a>(values: &'a [Value], _context: &CallContext) -> Result<Self::Refs<'a>, RuntimeError> {
        ensure_exhausted(values.iter())
    }
}

fn next_arg<'a, X: ExtractArg>(
    iter: &mut slice::Iter<'a, Value>,
    context: &CallContext,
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
        impl<$($ty: ExtractArg),+> ExtractArgs for ($($ty,)+) {
            type Refs<'a> = ($($ty::Ref<'a>,)+);

            fn extract<'a>(values: &'a [Value], context: &CallContext) -> Result<Self::Refs<'a>, RuntimeError> {
                let mut iter = values.iter();
                let result = ($(next_arg::<$ty>(&mut iter, context)?,)+);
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
// Class-restricted arguments
// ---------------------------------------------------------------------------------------------------------------------

/// A node usable as an argument where class `C` is required: a scalar or RNG node of class `C` or stronger.
pub trait ScalarArg<SP: SessionParameters, C: Class>: sealed::ScalarArg<SP> {
    /// How the argument is passed to the function.
    type Extract: ExtractArg;
}

impl<SP: SessionParameters, C1: Class, T> sealed::ScalarArg<SP> for Classified<C1, Scalar<SP, T>> {
    fn node(&self) -> ScalarRef<SP> {
        self.node.node.clone()
    }
}

impl<SP, T, C, C1> ScalarArg<SP, C> for Classified<C1, Scalar<SP, T>>
where
    SP: SessionParameters,
    T: Erasable,
    C: Class,
    C1: AtLeast<C>,
{
    type Extract = ByRef<T>;
}

impl<SP: SessionParameters, C1: Class> sealed::ScalarArg<SP> for Classified<C1, Rng<SP>> {
    fn node(&self) -> ScalarRef<SP> {
        self.node.node.clone()
    }
}

impl<SP, C, C1> ScalarArg<SP, C> for Classified<C1, Rng<SP>>
where
    SP: SessionParameters,
    C: Class,
    C1: AtLeast<C>,
{
    type Extract = FreshRng<SP>;
}

/// Arguments of a scalar function requiring class `C`: `()`, `&x`, or a tuple `(&x1, &x2, ...)`
/// of scalar nodes of class `C` or stronger.
pub trait ScalarArgs<SP: SessionParameters, C: Class>: sealed::ScalarArgs<SP> {
    /// The types of the arguments' values.
    type Types: ExtractArgs;
}

impl<SP: SessionParameters> sealed::ScalarArgs<SP> for () {
    fn nodes(self) -> Vec<ScalarRef<SP>> {
        Vec::new()
    }
}

impl<SP: SessionParameters, C: Class> ScalarArgs<SP, C> for () {
    type Types = ();
}

impl<SP: SessionParameters, X: sealed::ScalarArg<SP>> sealed::ScalarArgs<SP> for &X {
    fn nodes(self) -> Vec<ScalarRef<SP>> {
        vec![self.node()]
    }
}

impl<SP: SessionParameters, C: Class, X: ScalarArg<SP, C>> ScalarArgs<SP, C> for &X {
    type Types = Single<X::Extract>;
}

macro_rules! impl_tuple_args {
    ($($ty:ident $var:ident),+) => {
        impl<SP: SessionParameters, $($ty: sealed::ScalarArg<SP>),+> sealed::ScalarArgs<SP> for ($(&$ty,)+) {
            fn nodes(self) -> Vec<ScalarRef<SP>> {
                let ($($var,)+) = self;
                vec![$($var.node()),+]
            }
        }

        impl<SP: SessionParameters, C: Class, $($ty: ScalarArg<SP, C>),+> ScalarArgs<SP, C> for ($(&$ty,)+) {
            type Types = ($($ty::Extract,)+);
        }
    };
}

impl_tuple_args!(X1 x1);
impl_tuple_args!(X1 x1, X2 x2);
impl_tuple_args!(X1 x1, X2 x2, X3 x3);
impl_tuple_args!(X1 x1, X2 x2, X3 x3, X4 x4);
impl_tuple_args!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5);
impl_tuple_args!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6);
impl_tuple_args!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6, X7 x7);
impl_tuple_args!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6, X7 x7, X8 x8);
