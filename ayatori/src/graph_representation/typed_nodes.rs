#![allow(missing_docs)] // TODO:

use alloc::format;
use core::marker::PhantomData;

use super::{
    any_node::AnyNode,
    specific_nodes::{
        Collect, ComputeMapping, ComputeScalar, Constant, DeserializeAndCheck, GeneralizedNode, MergeScalars, Node,
        NodeId, Receive,
    },
    union_nodes::{Dependency, OutputNode},
};
use crate::{
    entities::{ConstantTag, Erasable, RuntimeError},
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

impl<SP, T> SubprotocolArg for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    fn id(&self) -> usize {
        self.inner_ref().id()
    }
}

impl<SP, T> SubprotocolOutput for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    fn tree_with_added_prefix(self, prefix: &str, stop_at: &[usize]) -> Result<Self, RuntimeError> {
        // TODO: can we make it type-safe here, and push the `try_into()` deeper into the call stack?
        let node = AnyNode::from(self.inner)
            .tree_with_added_prefix(prefix, stop_at)
            .try_into()
            .map_err(|err| {
                RuntimeError::new(format!(
                    "Expected `tree_with_added_prefix` to be type-stable, got {err}"
                ))
            })?;
        Ok(Self::new(node))
    }
}

impl<SP, T> ProtocolOutput<SP> for TComputeScalar<SP, T>
where
    SP: SessionParameters,
    T: Erasable + Clone,
{
    type Type = T;
    fn into_untyped(self) -> OutputNode<SP> {
        OutputNode::from(self.inner)
    }
}

// TODO: this is different from the way we handle args (conversion trait).
// We do need an actual dependency type, to handle multiple branches creating a single value;
// will we ever need this for args? Perhaps?
impl<SP, T> From<&TComputeScalar<SP, T>> for Dependency<SP>
where
    SP: SessionParameters,
    T: Erasable,
{
    fn from(source: &TComputeScalar<SP, T>) -> Self {
        Self::ComputeScalar(source.inner_ref().get_strong_ref())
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

// TODO: this may not be needed when forwarding is in place
#[derive_where::derive_where(Debug)]
pub struct TReceive<SP: SessionParameters, T: Erasable> {
    pub(crate) inner: Node<Receive<SP>>,
    phantom: PhantomData<fn() -> T>,
}

impl<SP, T> TReceive<SP, T>
where
    SP: SessionParameters,
    T: Erasable,
{
    pub(crate) fn new(inner: Node<Receive<SP>>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }

    pub(crate) fn inner_ref(&self) -> &Node<Receive<SP>> {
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

impl<SP, L, R> From<&TMergeScalars<SP, L, R>> for Dependency<SP>
where
    SP: SessionParameters,
    L: Erasable,
    R: Erasable,
{
    fn from(source: &TMergeScalars<SP, L, R>) -> Self {
        Self::MergeScalars(source.inner_ref().get_strong_ref())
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

    pub(crate) fn inner_ref(&self) -> &Node<Constant<SP>> {
        &self.inner
    }

    pub(crate) fn store_in(&self) -> &ConstantTag {
        &self.inner.as_ref().store_in
    }
}

/// A node that can serve as a subprotocol input.
pub trait SubprotocolArg {
    // TODO: hide in a sealed trait
    fn id(&self) -> NodeId;
}

/// A node that can be a subprotocol output.
pub trait SubprotocolOutput: Sized {
    // TODO: hide in a sealed trait
    fn tree_with_added_prefix(self, prefix: &str, stop_at: &[NodeId]) -> Result<Self, RuntimeError>;
}

/// A node that can be a protocol output.
pub trait ProtocolOutput<SP: SessionParameters> {
    type Type: Erasable + Clone;
    // TODO: hide in a sealed trait
    fn into_untyped(self) -> OutputNode<SP>;
}
