#![allow(missing_docs)] // TODO:

use core::marker::PhantomData;

use super::{
    specific_nodes::{
        Collect, ComputeMapping, ComputeScalar, Constant, DeserializeAndCheck, GeneralizedNode, MergeScalars, Node,
    },
    union_nodes::Dependency,
};
use crate::{
    entities::{ConstantTag, Erasable},
    traits::SessionParameters,
};

#[derive_where::derive_where(Debug)]
pub struct TComputeScalar<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<ComputeScalar<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<ComputeScalar<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<ComputeScalar<SP>> {
        &self.inner
    }

    // TODO: temporarily `pub` to convert the protocol's output to the erased node.
    // Can be made crate-private when we got rid of ComposableProtocol, and the output node is typed.
    #[must_use]
    pub fn inner(self) -> Node<ComputeScalar<SP>> {
        self.inner
    }

    #[must_use]
    pub fn with_dependency(self, dependency: impl Into<Dependency<SP>>) -> Self {
        Self::new(self.inner.with_dependency(dependency))
    }
}

#[derive_where::derive_where(Debug)]
pub struct TComputeMapping<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<ComputeMapping<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TComputeMapping<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<ComputeMapping<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<ComputeMapping<SP>> {
        &self.inner
    }

    #[must_use]
    pub fn with_dependency(self, dependency: impl Into<Dependency<SP>>) -> Self {
        Self::new(self.inner.with_dependency(dependency))
    }
}

#[derive_where::derive_where(Debug)]
pub struct TDeserializeAndCheck<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<DeserializeAndCheck<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TDeserializeAndCheck<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<DeserializeAndCheck<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<DeserializeAndCheck<SP>> {
        &self.inner
    }
}

#[derive_where::derive_where(Debug)]
pub struct TCollect<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<Collect<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TCollect<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<Collect<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<Collect<SP>> {
        &self.inner
    }
}

impl<SP, T> From<&TCollect<SP, T>> for Dependency<SP>
where
    SP: SessionParameters,
    T: Erasable,
{
    fn from(source: &TCollect<SP, T>) -> Self {
        Self::Collect(source.inner_ref().get_strong_ref())
    }
}

#[derive_where::derive_where(Debug)]
pub struct TMergeScalars<SP: SessionParameters, L: Erasable, R: Erasable> {
    pub(crate) inner: Node<MergeScalars<SP>>,
    phantom: PhantomData<fn() -> (L, R)>,
}

impl<SP, L, R> TMergeScalars<SP, L, R>
where
    SP: SessionParameters,
    L: Erasable,
    R: Erasable,
{
    pub(crate) fn new(inner: Node<MergeScalars<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<MergeScalars<SP>> {
        &self.inner
    }
}

#[derive_where::derive_where(Debug)]
pub struct TConstant<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<Constant<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TConstant<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<Constant<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn store_in(&self) -> &ConstantTag {
        &self.inner.as_ref().store_in
    }
}
