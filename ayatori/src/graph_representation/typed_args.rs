#![allow(missing_docs)] // TODO:

use alloc::{collections::BTreeMap, vec, vec::Vec};

use super::{
    specific_nodes::{GeneralizedNode, Node, SessionRng},
    typed_nodes::{TCollect, TComputeMapping, TComputeScalar, TConstant, TMergeScalars, TReceive},
    union_nodes::{BroadcastArg, CollectArg, ComputeMappingArg, ComputeScalarArg, DirectMessageArg},
};
use crate::{
    entities::{Erasable, OneOrBoth, VerifiedValue},
    graph_representation::typed_nodes::TDeserializeAndCheck,
    traits::SessionParameters,
};

// TODO: is it essentially the same as ScalarFnArg?
pub trait TComputeScalarArg<SP: SessionParameters> {
    type Type: Erasable;

    // TODO: to be hidden in a sealed trait
    fn erase(&self) -> ComputeScalarArg<SP>;
}

impl<SP, T> TComputeScalarArg<SP> for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> ComputeScalarArg<SP> {
        ComputeScalarArg::ComputeScalar(self.inner_ref().get_strong_ref())
    }
}

impl<SP> TComputeScalarArg<SP> for Node<SessionRng<SP>>
where
    SP: SessionParameters,
{
    type Type = SP::Rng;

    fn erase(&self) -> ComputeScalarArg<SP> {
        ComputeScalarArg::SessionRng(self.get_strong_ref())
    }
}

impl<SP, T> TComputeScalarArg<SP> for TCollect<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = BTreeMap<SP::Verifier, T>;

    fn erase(&self) -> ComputeScalarArg<SP> {
        ComputeScalarArg::Collect(self.inner_ref().get_strong_ref())
    }
}

impl<SP, L, R> TComputeScalarArg<SP> for TMergeScalars<SP, L, R>
where
    SP: SessionParameters,
    L: Erasable,
    R: Erasable,
{
    type Type = OneOrBoth<L, R>;

    fn erase(&self) -> ComputeScalarArg<SP> {
        ComputeScalarArg::MergeScalars(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TComputeScalarArg<SP> for TConstant<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = BTreeMap<SP::Verifier, T>;

    fn erase(&self) -> ComputeScalarArg<SP> {
        ComputeScalarArg::Constant(self.inner_ref().get_strong_ref())
    }
}

pub trait TComputeMappingArg<SP: SessionParameters> {
    type Type: Erasable;

    // TODO: to be hidden in a sealed trait
    fn erase(&self) -> ComputeMappingArg<SP>;
}

impl<SP, T> TComputeMappingArg<SP> for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> ComputeMappingArg<SP> {
        ComputeMappingArg::ComputeScalar(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TComputeMappingArg<SP> for TCollect<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = BTreeMap<SP::Verifier, T>;

    fn erase(&self) -> ComputeMappingArg<SP> {
        ComputeMappingArg::Collect(self.inner_ref().get_strong_ref())
    }
}

impl<SP, L, R> TComputeMappingArg<SP> for TMergeScalars<SP, L, R>
where
    SP: SessionParameters,
    L: Erasable,
    R: Erasable,
{
    type Type = OneOrBoth<L, R>;

    fn erase(&self) -> ComputeMappingArg<SP> {
        ComputeMappingArg::MergeScalars(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TComputeMappingArg<SP> for TComputeMapping<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> ComputeMappingArg<SP> {
        ComputeMappingArg::ComputeMapping(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TComputeMappingArg<SP> for TDeserializeAndCheck<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> ComputeMappingArg<SP> {
        ComputeMappingArg::DeserializeAndCheck(self.inner_ref().get_strong_ref())
    }
}

pub trait TBroadcastArg<SP: SessionParameters> {
    type Type: Erasable;

    // TODO: to be hidden in a sealed trait
    fn erase(&self) -> BroadcastArg<SP>;
}

impl<SP, T> TBroadcastArg<SP> for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> BroadcastArg<SP> {
        BroadcastArg::ComputeScalar(self.inner_ref().get_strong_ref())
    }
}

pub trait TDirectMessageArg<SP: SessionParameters> {
    type Type: Erasable;

    // TODO: to be hidden in a sealed trait
    fn erase(&self) -> DirectMessageArg<SP>;
}

impl<SP, T> TDirectMessageArg<SP> for TComputeMapping<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> DirectMessageArg<SP> {
        DirectMessageArg::ComputeMapping(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TDirectMessageArg<SP> for TDeserializeAndCheck<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> DirectMessageArg<SP> {
        DirectMessageArg::DeserializeAndCheck(self.inner_ref().get_strong_ref())
    }
}

/// A list of arguments to a [`TComputeScalar`] node.
pub trait TComputeScalarArgs<SP: SessionParameters> {
    // TODO: to be hidden in a sealed trait
    fn erase(self) -> Vec<ComputeScalarArg<SP>>;
}

macro_rules! impl_tcompute_scalar_args {
    () => {
        impl<SP: SessionParameters> TComputeScalarArgs<SP> for () {
            fn erase(self) -> Vec<ComputeScalarArg<SP>> {
                Vec::new()
            }
        }
    };
    ($($A:ident),+ $(,)?) => {
        impl<SP, $($A),+> TComputeScalarArgs<SP> for ($(&$A,)+)
        where
            SP: SessionParameters,
            $($A: TComputeScalarArg<SP>,)+
        {
            #[expect(non_snake_case, reason = "type parameter names are reused as bindings")]
            fn erase(self) -> Vec<ComputeScalarArg<SP>> {
                let ($($A,)+) = self;
                vec![$($A.erase()),+]
            }
        }
    };
}

impl_tcompute_scalar_args!();
impl_tcompute_scalar_args!(A1);
impl_tcompute_scalar_args!(A1, A2);
impl_tcompute_scalar_args!(A1, A2, A3);
impl_tcompute_scalar_args!(A1, A2, A3, A4);

/// A list of arguments to a [`TComputeMapping`] node.
pub trait TComputeMappingArgs<SP: SessionParameters> {
    // TODO: to be hidden in a sealed trait
    fn erase(self) -> Vec<ComputeMappingArg<SP>>;
}

macro_rules! impl_tcompute_mapping_args {
    () => {
        impl<SP: SessionParameters> TComputeMappingArgs<SP> for () {
            fn erase(self) -> Vec<ComputeMappingArg<SP>> {
                Vec::new()
            }
        }
    };
    ($($A:ident),+ $(,)?) => {
        impl<SP, $($A),+> TComputeMappingArgs<SP> for ($(&$A,)+)
        where
            SP: SessionParameters,
            $($A: TComputeMappingArg<SP>,)+
        {
            #[expect(non_snake_case, reason = "type parameter names are reused as bindings")]
            fn erase(self) -> Vec<ComputeMappingArg<SP>> {
                let ($($A,)+) = self;
                vec![$($A.erase()),+]
            }
        }
    };
}

impl_tcompute_mapping_args!();
impl_tcompute_mapping_args!(A1);
impl_tcompute_mapping_args!(A1, A2);
impl_tcompute_mapping_args!(A1, A2, A3);
impl_tcompute_mapping_args!(A1, A2, A3, A4);

pub trait TCollectArg<SP: SessionParameters> {
    type Type;

    // TODO: to be hidden in a sealed trait
    fn erase(&self) -> CollectArg<SP>;
}

impl<SP, T> TCollectArg<SP> for TComputeMapping<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> CollectArg<SP> {
        CollectArg::ComputeMapping(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TCollectArg<SP> for TDeserializeAndCheck<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = T;

    fn erase(&self) -> CollectArg<SP> {
        CollectArg::DeserializeAndCheck(self.inner_ref().get_strong_ref())
    }
}

impl<SP, T> TCollectArg<SP> for TReceive<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    type Type = VerifiedValue<SP>;

    fn erase(&self) -> CollectArg<SP> {
        CollectArg::Receive(self.inner_ref().get_strong_ref())
    }
}
