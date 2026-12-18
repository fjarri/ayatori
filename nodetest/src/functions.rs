//! Typed positional function arguments and type-erased function storage.
//!
//! User functions receive their arguments as typed references, e.g. for arguments `(&a, &b)`
//! with `a: Public<Scalar<SP, u32>>`, `b: Public<Scalar<SP, String>>`, the function takes `(&u32, &String)`.
//! A mapping argument of a mapping function is passed as a reference to the entry being computed.
//! The exception is an RNG node: for it, the function receives a fresh `SP::Rng` by value,
//! derived for that specific call.
//! Internally the function is wrapped into one taking a list of erased values in the same order.
//!
//! Which nodes are accepted is determined by [`FnArgs<SP, K, C>`]: scalar functions (`K = ScalarFn`)
//! take scalar and RNG nodes, mapping functions (`K = MappingFn`) take mapping nodes as well;
//! in both cases the nodes must have class `C` or a stronger one (that is, arguments are implicitly cast
//! to the required class).

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    slice,
};

use derive_where::derive_where;

use crate::{
    classes::{Class, WeakensTo},
    entities::{
        Either, Erasable, MaybeAttributableError, NonAdversarialError, RuntimeError, SenderError, SessionParameters,
        ThirdPartyError, UnattributableFailure, Value,
    },
    nodes::{Mapping, Node, NodeRef, Rng, RngSource, Scalar},
    sealed,
};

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
    /// `mf-a`: a failure is blamed on the party whose entry is being computed.
    Attributable(ErasedMappingFn<SP, MaybeAttributableError<SenderError>>),
    /// `mf-u`
    Unattributable(ErasedMappingFn<SP, UnattributableFailure>),
}

impl<SP: SessionParameters> Debug for MappingFunction<SP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Infallible(_) => "mf-inf",
            Self::Attributable(_) => "mf-a",
            Self::Unattributable(_) => "mf-u",
        };
        write!(f, "{kind}")
    }
}

pub(crate) fn erase_scalar_fn<SP, A, R, E, F>(function: F) -> ErasedScalarFn<SP, E>
where
    SP: SessionParameters,
    A: ExtractArgs<SP>,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(A::Refs<'a>) -> Result<R, E>,
{
    Arc::new(move |values: &[Value], context: &CallContext<SP>| function(A::extract(values, context)?).map(Value::new))
}

/// Erases a fork function; the resulting value is `Either<Value, Value>`.
pub(crate) fn erase_fork_fn<SP, A, L, R, E, F>(function: F) -> ErasedScalarFn<SP, E>
where
    SP: SessionParameters,
    A: ExtractArgs<SP>,
    L: Erasable,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(A::Refs<'a>) -> Result<Either<L, R>, E>,
{
    Arc::new(move |values: &[Value], context: &CallContext<SP>| {
        let result = match function(A::extract(values, context)?)? {
            Either::Left(value) => Either::<Value, Value>::Left(Value::new(value)),
            Either::Right(value) => Either::Right(Value::new(value)),
        };
        Ok(Value::new(result))
    })
}

pub(crate) fn erase_mapping_fn<SP, A, R, E, F>(function: F) -> ErasedMappingFn<SP, E>
where
    SP: SessionParameters,
    A: ExtractArgs<SP>,
    R: Erasable,
    E: From<RuntimeError>,
    F: 'static + Send + Sync + for<'a> Fn(&'a SP::Verifier, A::Refs<'a>) -> Result<R, E>,
{
    Arc::new(move |id: &SP::Verifier, values: &[Value], context: &CallContext<SP>| {
        function(id, A::extract(values, context)?).map(Value::new)
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// Extracting typed values
// ---------------------------------------------------------------------------------------------------------------------

/// The context of a single function call.
///
/// Used to derive per-call values from the stored ones (currently, a fresh RNG for every call).
// TODO: can it be `pub(crate)`?
#[derive_where(Debug, Clone)]
pub struct CallContext<SP: SessionParameters> {
    /// The slot name of the node being computed.
    pub(crate) slot: String,
    /// The ID of the entry being computed, for mapping functions.
    pub(crate) entry: Option<SP::Verifier>,
}

/// How a single argument is passed to the user function.
// TODO: can `extract()` be hidden in a sealed trait?
pub trait ExtractArg<SP: SessionParameters>: 'static {
    /// What the user function receives for this argument.
    type Ref<'a>;

    #[doc(hidden)]
    fn extract<'a>(value: &'a Value, context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError>;
}

/// An argument passed as a reference to the stored value of type `T`
/// (for a mapping argument of a mapping function, the entry being computed).
#[derive(Debug)]
pub struct ByRef<T>(PhantomData<fn() -> T>);

impl<SP: SessionParameters, T: Erasable> ExtractArg<SP> for ByRef<T> {
    type Ref<'a> = &'a T;

    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        value.downcast_ref::<T>()
    }
}

/// An argument passed as a fresh RNG, derived for this call from the stored [`RngSource`].
#[derive(Debug, Clone, Copy)]
pub struct FreshRng;

impl<SP: SessionParameters> ExtractArg<SP> for FreshRng {
    type Ref<'a> = SP::Rng;

    fn extract<'a>(value: &'a Value, context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        value.downcast_ref::<RngSource<SP>>()?.derive(context)
    }
}

/// A `'static` description of argument types that can extract typed values from erased values.
///
/// Kept separate from the argument tuples themselves (which hold references to nodes)
/// so that it can be captured in the `'static` erased function.
pub trait ExtractArgs<SP: SessionParameters>: 'static {
    /// What the user function receives.
    type Refs<'a>;

    #[doc(hidden)]
    fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError>;
}

/// Argument types for a single argument passed without a tuple.
#[derive(Debug)]
pub struct Single<X>(PhantomData<fn() -> X>);

impl<SP: SessionParameters, X: ExtractArg<SP>> ExtractArgs<SP> for Single<X> {
    type Refs<'a> = X::Ref<'a>;

    fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError> {
        let mut iter = values.iter();
        let result = next_arg::<SP, X>(&mut iter, context)?;
        ensure_exhausted(iter)?;
        Ok(result)
    }
}

impl<SP: SessionParameters> ExtractArgs<SP> for () {
    type Refs<'a> = ();

    fn extract<'a>(values: &'a [Value], _context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError> {
        ensure_exhausted(values.iter())
    }
}

fn next_arg<'a, SP: SessionParameters, X: ExtractArg<SP>>(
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
        impl<SP: SessionParameters, $($ty: ExtractArg<SP>),+> ExtractArgs<SP> for ($($ty,)+) {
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
// Class-restricted arguments
// ---------------------------------------------------------------------------------------------------------------------

/// The kind of function the arguments are for: [`ScalarFn`] or [`MappingFn`].
pub trait FnKind: sealed::FnKind {}

/// Arguments of a scalar function (`sf` or `fork`): scalars only.
#[derive(Debug, Clone, Copy)]
pub struct ScalarFn;

/// Arguments of a mapping function (`mf`): scalars and mappings.
#[derive(Debug, Clone, Copy)]
pub struct MappingFn;

impl sealed::FnKind for ScalarFn {}
impl sealed::FnKind for MappingFn {}
impl FnKind for ScalarFn {}
impl FnKind for MappingFn {}

/// A node usable as an argument of a function of kind `K` where class `C` is required:
/// a node of an acceptable type, of class `C` or stronger.
pub trait FnArg<SP: SessionParameters, K: FnKind, C: Class>: sealed::FnArg<SP> {
    /// How the argument is passed to the function.
    type Extract: ExtractArg<SP>;
}

impl<SP: SessionParameters, C1: Class, T> sealed::FnArg<SP> for Node<C1, Scalar<SP, T>> {
    fn node(&self) -> NodeRef<SP> {
        self.node.node.clone()
    }
}

impl<SP, K, T, C, C1> FnArg<SP, K, C> for Node<C1, Scalar<SP, T>>
where
    SP: SessionParameters,
    K: FnKind,
    T: Erasable,
    C: Class,
    C1: WeakensTo<C>,
{
    type Extract = ByRef<T>;
}

impl<SP: SessionParameters, C1: Class> sealed::FnArg<SP> for Node<C1, Rng<SP>> {
    fn node(&self) -> NodeRef<SP> {
        self.node.node.clone()
    }
}

impl<SP, K, C, C1> FnArg<SP, K, C> for Node<C1, Rng<SP>>
where
    SP: SessionParameters,
    K: FnKind,
    C: Class,
    C1: WeakensTo<C>,
{
    type Extract = FreshRng;
}

impl<SP: SessionParameters, C1: Class, T> sealed::FnArg<SP> for Node<C1, Mapping<SP, T>> {
    fn node(&self) -> NodeRef<SP> {
        self.node.node.clone()
    }
}

impl<SP, T, C, C1> FnArg<SP, MappingFn, C> for Node<C1, Mapping<SP, T>>
where
    SP: SessionParameters,
    T: Erasable,
    C: Class,
    C1: WeakensTo<C>,
{
    type Extract = ByRef<T>;
}

/// Arguments of a function of kind `K` requiring class `C`: `()`, `&x`, or a tuple `(&x1, &x2, ...)`
/// of [`FnArg`] nodes.
pub trait FnArgs<SP: SessionParameters, K: FnKind, C: Class>: sealed::FnArgs<SP> {
    /// The types of the arguments' values.
    type Types: ExtractArgs<SP>;
}

impl<SP: SessionParameters> sealed::FnArgs<SP> for () {
    fn nodes(self) -> Vec<NodeRef<SP>> {
        Vec::new()
    }
}

impl<SP: SessionParameters, K: FnKind, C: Class> FnArgs<SP, K, C> for () {
    type Types = ();
}

impl<SP: SessionParameters, X: sealed::FnArg<SP>> sealed::FnArgs<SP> for &X {
    fn nodes(self) -> Vec<NodeRef<SP>> {
        vec![self.node()]
    }
}

impl<SP: SessionParameters, K: FnKind, C: Class, X: FnArg<SP, K, C>> FnArgs<SP, K, C> for &X {
    type Types = Single<X::Extract>;
}

macro_rules! impl_tuple_args {
    ($($ty:ident $var:ident),+) => {
        impl<SP: SessionParameters, $($ty: sealed::FnArg<SP>),+> sealed::FnArgs<SP> for ($(&$ty,)+) {
            fn nodes(self) -> Vec<NodeRef<SP>> {
                let ($($var,)+) = self;
                vec![$($var.node()),+]
            }
        }

        impl<SP: SessionParameters, K: FnKind, C: Class, $($ty: FnArg<SP, K, C>),+> FnArgs<SP, K, C> for ($(&$ty,)+) {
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
