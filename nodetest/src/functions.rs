//! Typed positional function arguments and type-erased function storage.
//!
//! User functions receive their arguments as typed references, e.g. for arguments `(&a, &b)`
//! with `a: Infallible<Scalar<SP, u32>>`, `b: Infallible<Scalar<SP, String>>`, the function takes `(&u32, &String)`.
//! Internally the function is wrapped into one taking a list of erased values in the same order.
//!
//! Which node classes are accepted is determined by the argument traits:
//! [`InfallibleArgs`] only accept `Infallible` nodes, [`AttributableArgs`] accept `Infallible` and `Attributable`,
//! and [`UnattributableArgs`] accept all three (that is, arguments are implicitly cast to the required class).

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    fmt::{self, Debug},
    marker::PhantomData,
    slice,
};

use derive_where::derive_where;

use crate::{
    classes::{Attributable, Infallible, Unattributable},
    entities::{
        Erasable, MaybeAttributableError, RuntimeError, SessionParameters, ThirdPartyError, UnattributableError,
        UnattributableFailure, Value,
    },
    nodes::{Scalar, ScalarRef},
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

macro_rules! define_class_args {
    (
        $(#[$arg_meta:meta])* $arg_trait:ident,
        $(#[$args_meta:meta])* $args_trait:ident,
        [$($wrapper:ident),+]
    ) => {
        $(#[$arg_meta])*
        pub trait $arg_trait<SP: SessionParameters> {
            /// The type of the node's value.
            type Item: Erasable;

            #[doc(hidden)]
            fn node(&self) -> ScalarRef<SP>;
        }

        $(
            impl<SP: SessionParameters, T: Erasable> $arg_trait<SP> for $wrapper<Scalar<SP, T>> {
                type Item = T;

                fn node(&self) -> ScalarRef<SP> {
                    self.0.strong_ref().node
                }
            }
        )+

        $(#[$args_meta])*
        pub trait $args_trait<SP: SessionParameters> {
            /// The types of the arguments' values.
            type Types: ExtractArgs;

            #[doc(hidden)]
            fn nodes(self) -> Vec<ScalarRef<SP>>;
        }

        impl<SP: SessionParameters> $args_trait<SP> for () {
            type Types = ();

            fn nodes(self) -> Vec<ScalarRef<SP>> {
                Vec::new()
            }
        }

        impl<SP: SessionParameters, X: $arg_trait<SP>> $args_trait<SP> for &X {
            type Types = Single<X::Item>;

            fn nodes(self) -> Vec<ScalarRef<SP>> {
                vec![self.node()]
            }
        }

        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3, X4 x4);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3, X4 x4, X5 x5);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6, X7 x7);
        define_class_args!(@tuple $arg_trait, $args_trait, X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6, X7 x7, X8 x8);
    };

    (@tuple $arg_trait:ident, $args_trait:ident, $($ty:ident $var:ident),+) => {
        impl<SP: SessionParameters, $($ty: $arg_trait<SP>),+> $args_trait<SP> for ($(&$ty,)+) {
            type Types = ($($ty::Item,)+);

            fn nodes(self) -> Vec<ScalarRef<SP>> {
                let ($($var,)+) = self;
                vec![$($var.node()),+]
            }
        }
    };
}

define_class_args!(
    /// A node usable where an `Infallible` node is required.
    InfallibleArg,
    /// Arguments of an `sf-inf` function: `()`, `&x`, or a tuple `(&x1, &x2, ...)` of `Infallible` nodes.
    InfallibleArgs,
    [Infallible]
);

define_class_args!(
    /// A node usable where an `Attributable` node is required (that is, `Infallible` or `Attributable`).
    AttributableArg,
    /// Arguments of an `sf-a` function: `()`, `&x`, or a tuple `(&x1, &x2, ...)`
    /// of `Infallible` or `Attributable` nodes.
    AttributableArgs,
    [Infallible, Attributable]
);

define_class_args!(
    /// A node usable where an `Unattributable` node is required (that is, a node of any class).
    UnattributableArg,
    /// Arguments of an `sf-u` function: `()`, `&x`, or a tuple `(&x1, &x2, ...)` of nodes of any class.
    UnattributableArgs,
    [Infallible, Attributable, Unattributable]
);
