//! Adding a prefix to the slot names and message labels of a part of the graph,
//! so that the same graph-building code can be used several times in one protocol.

use alloc::collections::BTreeMap;
use core::marker::PhantomData;

use super::{
    classes::Class,
    entities::{RuntimeError, SessionParameters},
    graph::{NodeRef, next_seq, prefixed},
    nodes::{Forwardable, Mapping, Node, Rng, Scalar, Sent},
    sealed,
    traversal::{Edges, leaves_first},
};

/// Recreates the nodes created after a certain point, with a prefix added to their names and labels.
///
/// Like `NodeRef`, it appears in sealed trait signatures, so it has to be `pub`,
/// but it is not re-exported, so users cannot name it.
#[derive(Debug)]
pub struct Rebuilder<SP: SessionParameters> {
    /// Nodes with sequence numbers below this one were created before [`with_prefix`] was called.
    first_seq: usize,
    prefix: alloc::string::String,
    /// Old node ID to the new node.
    rebuilt: BTreeMap<usize, NodeRef<SP>>,
}

impl<SP: SessionParameters> Rebuilder<SP> {
    fn map(&self, node: &NodeRef<SP>) -> NodeRef<SP> {
        // Since the nodes are processed leaves first, every rebuilt argument is already in the map.
        self.rebuilt.get(&node.id()).cloned().unwrap_or_else(|| node.clone())
    }

    pub(crate) fn rebuild(&mut self, root: &NodeRef<SP>) -> Result<NodeRef<SP>, RuntimeError> {
        for node in leaves_first(root, Edges::All) {
            let inner = node.node();
            if inner.seq < self.first_seq || self.rebuilt.contains_key(&node.id()) {
                continue;
            }
            let kind = inner.kind.rebuilt(&self.prefix, &|arg| self.map(arg));
            let mut new_node =
                NodeRef::new_with_prefix(prefixed(&self.prefix, &inner.prefix), inner.name.clone(), kind);
            for dependency in &inner.dependencies {
                new_node = new_node.with_dependency(self.map(dependency))?;
            }
            self.rebuilt.insert(node.id(), new_node);
        }
        Ok(self.map(root))
    }
}

/// Something holding nodes that can be returned from the closure passed to [`with_prefix`].
pub trait Prefixable<SP: SessionParameters>: sealed::Prefixable<SP> {}

impl<SP: SessionParameters, T: sealed::Prefixable<SP>> Prefixable<SP> for T {}

impl<SP: SessionParameters, C: Class, T> sealed::Prefixable<SP> for Node<C, Scalar<SP, T>> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        rebuilder
            .rebuild(&self.node.node)
            .map(|node| Self::new(Scalar::from_node(node)))
    }
}

impl<SP: SessionParameters, C: Class, T> sealed::Prefixable<SP> for Node<C, Mapping<SP, T>> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        rebuilder
            .rebuild(&self.node.node)
            .map(|node| Self::new(Mapping::from_node(node)))
    }
}

impl<SP: SessionParameters, C: Class> sealed::Prefixable<SP> for Node<C, Sent<SP>> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        rebuilder.rebuild(&self.node.node).map(|node| Self::new(Sent { node }))
    }
}

impl<SP: SessionParameters, C: Class> sealed::Prefixable<SP> for Node<C, Rng<SP>> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        rebuilder.rebuild(&self.node.node).map(|node| Self::new(Rng { node }))
    }
}

impl<SP: SessionParameters, C: Class, T> sealed::Prefixable<SP> for Node<C, Forwardable<SP, T>> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        let node = rebuilder.rebuild(&self.node.node)?;
        let unpacked = rebuilder.rebuild(&self.node.unpacked)?;
        Ok(Self::new(Forwardable {
            node,
            unpacked,
            phantom: PhantomData,
        }))
    }
}

impl<SP: SessionParameters> sealed::Prefixable<SP> for () {
    fn rebuild(self, _rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        Ok(())
    }
}

impl<SP: SessionParameters, T: sealed::Prefixable<SP>> sealed::Prefixable<SP> for alloc::vec::Vec<T> {
    fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
        self.into_iter().map(|item| item.rebuild(rebuilder)).collect()
    }
}

macro_rules! impl_tuple_prefixable {
    ($($ty:ident $var:ident),+) => {
        impl<SP: SessionParameters, $($ty: sealed::Prefixable<SP>),+> sealed::Prefixable<SP> for ($($ty,)+) {
            fn rebuild(self, rebuilder: &mut Rebuilder<SP>) -> Result<Self, RuntimeError> {
                let ($($var,)+) = self;
                Ok(($($var.rebuild(rebuilder)?,)+))
            }
        }
    };
}

impl_tuple_prefixable!(X1 x1);
impl_tuple_prefixable!(X1 x1, X2 x2);
impl_tuple_prefixable!(X1 x1, X2 x2, X3 x3);
impl_tuple_prefixable!(X1 x1, X2 x2, X3 x3, X4 x4);
impl_tuple_prefixable!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5);
impl_tuple_prefixable!(X1 x1, X2 x2, X3 x3, X4 x4, X5 x5, X6 x6);

/// Builds a part of the graph with `build`, and adds `prefix` to the names of all the nodes created by it
/// (and to the labels of the messages they send and receive).
///
/// This is how a sub-protocol is included in a larger protocol: the same graph-building function
/// can be called several times with different prefixes without the slot names or labels clashing.
/// Nodes created before the call (e.g. passed to `build` as arguments) are not affected.
/// A node named `x` gets the full name `prefix/x`; nested calls give `outer/inner/x`.
///
/// Since the nodes are immutable, the prefixed nodes are new nodes: the ones returned by `build`
/// should not be used directly, only the ones returned by this function.
pub fn with_prefix<SP, R, F>(prefix: &str, build: F) -> Result<R, RuntimeError>
where
    SP: SessionParameters,
    R: Prefixable<SP>,
    F: FnOnce() -> Result<R, RuntimeError>,
{
    let first_seq = next_seq();
    let result = build()?;
    let mut rebuilder = Rebuilder {
        first_seq,
        prefix: prefix.into(),
        rebuilt: BTreeMap::new(),
    };
    result.rebuild(&mut rebuilder)
}
