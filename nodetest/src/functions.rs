//! Typed positional function arguments and type-erased function storage.
//!
//! User functions receive their arguments as typed references, e.g. for arguments `(&a, &b)`
//! with `a: Public<Scalar<SP, u32>>`, `b: Public<Scalar<SP, String>>`, the function takes `(&u32, &String)`.
//! Internally the function is wrapped into one taking a list of erased values in the same order.
//!
//! Which node classes are accepted is determined by [`ScalarArgs<SP, C>`]: nodes of class `C` or any stronger one
//! (that is, arguments are implicitly cast to the required class).

use alloc::{sync::Arc, vec, vec::Vec};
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
    nodes::{Scalar, ScalarRef},
    sealed,
};

// ---------------------------------------------------------------------------------------------------------------------
// Erased functions
// ---------------------------------------------------------------------------------------------------------------------

type ErasedFn<E> = Arc<dyn Fn(&[Value]) -> Result<Value, E> + Send + Sync>;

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
    Arc::new(move |values: &[Value]| function(A::extract(values)?).map(Value::new))
}

// ---------------------------------------------------------------------------------------------------------------------
// Extracting typed values
// ---------------------------------------------------------------------------------------------------------------------

/// A `'static` description of argument types that can extract typed references from erased values.
///
/// Kept separate from the argument tuples themselves (which hold references to nodes)
/// so that it can be captured in the `'static` erased function.
pub trait ExtractArgs: 'static {
    /// What the user function receives.
    type Refs<'a>;

    #[doc(hidden)]
    fn extract(values: &[Value]) -> Result<Self::Refs<'_>, RuntimeError>;
}

/// Argument types for a single argument passed without a tuple.
#[derive(Debug)]
pub struct Single<T>(PhantomData<fn() -> T>);

impl<T: Erasable> ExtractArgs for Single<T> {
    type Refs<'a> = &'a T;

    fn extract(values: &[Value]) -> Result<Self::Refs<'_>, RuntimeError> {
        let mut iter = values.iter();
        let result = next_arg::<T>(&mut iter)?;
        ensure_exhausted(iter)?;
        Ok(result)
    }
}

impl ExtractArgs for () {
    type Refs<'a> = ();

    fn extract(values: &[Value]) -> Result<Self::Refs<'_>, RuntimeError> {
        ensure_exhausted(values.iter())
    }
}

fn next_arg<'a, T: Erasable>(iter: &mut slice::Iter<'a, Value>) -> Result<&'a T, RuntimeError> {
    iter.next()
        .ok_or_else(|| RuntimeError::new("Not enough arguments"))?
        .downcast_ref::<T>()
}

fn ensure_exhausted(mut iter: slice::Iter<'_, Value>) -> Result<(), RuntimeError> {
    match iter.next() {
        None => Ok(()),
        Some(_) => Err(RuntimeError::new("Too many arguments")),
    }
}

macro_rules! impl_extract_args {
    ($($ty:ident),+) => {
        impl<$($ty: Erasable),+> ExtractArgs for ($($ty,)+) {
            type Refs<'a> = ($(&'a $ty,)+);

            fn extract(values: &[Value]) -> Result<Self::Refs<'_>, RuntimeError> {
                let mut iter = values.iter();
                let result = ($(next_arg::<$ty>(&mut iter)?,)+);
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

/// A node usable as an argument where class `C` is required: a scalar node of class `C` or stronger.
pub trait ScalarArg<SP: SessionParameters, C: Class>: sealed::ScalarArg<SP> {
    /// The type of the node's value.
    type Item: Erasable;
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
    type Item = T;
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
    type Types = Single<X::Item>;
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
            type Types = ($($ty::Item,)+);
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
