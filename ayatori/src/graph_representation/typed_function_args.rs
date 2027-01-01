use alloc::{collections::BTreeMap, format, vec, vec::Vec};
use core::marker::PhantomData;

use signature::rand_core::SeedableRng;

use super::{
    specific_nodes::{GeneralizedNode, Node, SessionRng},
    typed_nodes::{TCollect, TComputeScalar, TConstant, TMergeScalars},
    union_nodes::ComputeScalarArg,
};
use crate::{
    entities::{Erasable, OneOrBoth, RuntimeError, Value},
    traced_error::TraceableResult,
    traits::SessionParameters,
};

#[derive_where::derive_where(Debug, Clone)]
pub struct CallContext<SP: SessionParameters> {
    // The slot name of the node being computed.
    //pub(crate) slot: String,
    /// The ID of the entry being computed, for mapping functions.
    #[expect(unused)]
    pub(crate) entry: Option<SP::Verifier>,
}

pub trait ScalarFnArg<SP: SessionParameters> {
    type Extract: ExtractArg<SP>;
    fn node(&self) -> ComputeScalarArg<SP>;
}

pub trait ScalarFnArgs<SP: SessionParameters> {
    type Types: ExtractArgs<SP>;
    fn nodes(self) -> Vec<ComputeScalarArg<SP>>;
}

pub trait ExtractArg<SP: SessionParameters>: 'static {
    /// What the user function receives for this argument.
    type Ref<'a>;

    #[expect(private_interfaces)]
    fn extract<'a>(value: &'a Value, context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError>;
}

pub trait ExtractArgs<SP: SessionParameters>: 'static {
    /// What the user function receives.
    type Refs<'a>;

    #[expect(private_interfaces)]
    fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError>;
}

pub type Refs<'a, SP, A> = <A as ExtractArgs<SP>>::Refs<'a>;

#[derive(Debug)]
pub struct ExtractRef<T>(PhantomData<fn() -> T>);

impl<SP: SessionParameters, T: Erasable> ExtractArg<SP> for ExtractRef<T> {
    type Ref<'a> = &'a T;

    #[expect(private_interfaces)]
    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        value.downcast_ref::<T>()
    }
}

#[derive(Debug)]
pub struct ExtractMap<T>(PhantomData<fn() -> T>);

impl<SP: SessionParameters, T: Erasable> ExtractArg<SP> for ExtractMap<T> {
    type Ref<'a> = BTreeMap<&'a SP::Verifier, &'a T>;

    #[expect(private_interfaces)]
    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        let value_map = value.downcast_ref::<BTreeMap<SP::Verifier, Value>>()?;
        // TODO: may be able to return a lighter struct that doesn't `collect()`
        // but just dynamically downcasts Values on request.
        value_map
            .iter()
            .map(|(id, value)| {
                value
                    .downcast_ref::<T>()
                    .map(|value_ref| (id, value_ref))
                    .or_with_context(|| format!("Failed to downcast the element `{id:?}` of the mapping argument"))
            })
            .collect()
    }
}

#[derive(Debug)]
pub struct ExtractOneOrBoth<L, R>(PhantomData<fn() -> (L, R)>);

impl<SP: SessionParameters, L: Erasable, R: Erasable> ExtractArg<SP> for ExtractOneOrBoth<L, R> {
    type Ref<'a> = OneOrBoth<&'a L, &'a R>;

    #[expect(private_interfaces)]
    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        let merged_value = value.downcast_ref::<OneOrBoth<Value, Value>>()?;
        Ok(match merged_value {
            OneOrBoth::Left(left) => OneOrBoth::Left(left.downcast_ref::<L>()?),
            OneOrBoth::Right(right) => OneOrBoth::Right(right.downcast_ref::<R>()?),
            OneOrBoth::Both { left, right } => OneOrBoth::Both {
                left: left.downcast_ref::<L>()?,
                right: right.downcast_ref::<R>()?,
            },
        })
    }
}

#[derive(Debug)]
pub struct ExtractRng<SP>(PhantomData<fn() -> SP>);

impl<SP: SessionParameters> ExtractArg<SP> for ExtractRng<SP> {
    type Ref<'a> = SP::Rng;

    #[expect(private_interfaces)]
    fn extract<'a>(value: &'a Value, _context: &CallContext<SP>) -> Result<Self::Ref<'a>, RuntimeError> {
        // TODO: since we are only using this to derive an RNG, it doesn't actually have to be an RNG itself.
        // Maybe a Seed? Or just a boxed bytestring?
        let mut rng: SP::Rng = value.downcast_ref::<SP::Rng>()?.clone();
        // TODO: use `context` here
        rng.try_fork()
            .map_err(|_err| RuntimeError::new("Failed to fork an RNG"))
    }
}

impl<SP: SessionParameters, T: Erasable> ScalarFnArg<SP> for TComputeScalar<SP, T> {
    type Extract = ExtractRef<T>;
    fn node(&self) -> ComputeScalarArg<SP> {
        self.inner_ref().get_strong_ref().into()
    }
}

impl<SP: SessionParameters, T: Erasable> ScalarFnArg<SP> for TConstant<SP, T> {
    type Extract = ExtractRef<T>;
    fn node(&self) -> ComputeScalarArg<SP> {
        self.inner_ref().get_strong_ref().into()
    }
}

impl<SP: SessionParameters, T: Erasable> ScalarFnArg<SP> for TCollect<SP, T> {
    type Extract = ExtractMap<T>;
    fn node(&self) -> ComputeScalarArg<SP> {
        self.inner_ref().get_strong_ref().into()
    }
}

impl<SP: SessionParameters, L: Erasable, R: Erasable> ScalarFnArg<SP> for TMergeScalars<SP, L, R> {
    type Extract = ExtractOneOrBoth<L, R>;
    fn node(&self) -> ComputeScalarArg<SP> {
        self.inner_ref().get_strong_ref().into()
    }
}

impl<SP: SessionParameters> ScalarFnArg<SP> for Node<SessionRng<SP>> {
    type Extract = ExtractRng<SP>;
    fn node(&self) -> ComputeScalarArg<SP> {
        self.get_strong_ref().into()
    }
}

// Macro implementations for different tuple sizes.

fn next_arg<'a, SP: SessionParameters, X: ExtractArg<SP>>(
    iter: &mut core::slice::Iter<'a, Value>,
    context: &CallContext<SP>,
) -> Result<X::Ref<'a>, RuntimeError> {
    X::extract(
        iter.next().ok_or_else(|| RuntimeError::new("Not enough arguments"))?,
        context,
    )
}

fn ensure_exhausted(mut iter: core::slice::Iter<'_, Value>) -> Result<(), RuntimeError> {
    match iter.next() {
        None => Ok(()),
        Some(_) => Err(RuntimeError::new("Too many arguments")),
    }
}

// TODO: is `static` bound needed here?
macro_rules! impl_extract_args {
    () => {
        impl<SP: SessionParameters> ExtractArgs<SP> for () {
            type Refs<'a> = ();

            fn extract<'a>(_values: &'a [Value], _context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError> {
                Ok(())
            }
        }
    };
    ($($arg:ident),+ $(,)?) => {
        impl<SP: SessionParameters, $($arg: ExtractArg<SP> + 'static),+> ExtractArgs<SP> for ($($arg,)+) {
            type Refs<'a> = ($($arg::Ref<'a>,)+);

            fn extract<'a>(values: &'a [Value], context: &CallContext<SP>) -> Result<Self::Refs<'a>, RuntimeError> {
                let mut iter = values.iter();
                let result = ($(next_arg::<SP, $arg>(&mut iter, context)?,)+);
                ensure_exhausted(iter)?;
                Ok(result)
            }
        }
    };
}

impl_extract_args!();
impl_extract_args!(A1);
impl_extract_args!(A1, A2);
impl_extract_args!(A1, A2, A3);
impl_extract_args!(A1, A2, A3, A4);

macro_rules! impl_scalar_fn_args {
    () => {
        impl<SP: SessionParameters> ScalarFnArgs<SP> for () {
            type Types = ();

            fn nodes(self) -> Vec<ComputeScalarArg<SP>> {
                vec![]
            }
        }
    };
    ($($arg:ident),+ $(,)?) => {
        impl<SP: SessionParameters, $($arg: ScalarFnArg<SP>),*> ScalarFnArgs<SP> for ($(&$arg,)+) {
            type Types = ($($arg::Extract,)+);

            #[expect(non_snake_case)]
            fn nodes(self) -> Vec<ComputeScalarArg<SP>> {
                let ($($arg,)*) = self;
                vec![$($arg.node()),+]
            }
        }
    };
}

impl_scalar_fn_args!();
impl_scalar_fn_args!(A1);
impl_scalar_fn_args!(A1, A2);
impl_scalar_fn_args!(A1, A2, A3);
impl_scalar_fn_args!(A1, A2, A3, A4);
