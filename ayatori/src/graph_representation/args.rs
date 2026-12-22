//! Class-restricted function arguments.
//!
//! Which nodes are accepted is determined by [`FnArgs<SP, K, C>`]: scalar functions (`K = ScalarFn`)
//! take scalar and RNG nodes, mapping functions (`K = MappingFn`) take mapping nodes as well;
//! in both cases the nodes must have class `C` or a stronger one (that is, arguments are implicitly cast
//! to the required class).

use alloc::{vec, vec::Vec};

use super::{
    classes::{Class, WeakensTo},
    entities::{Erasable, SessionParameters},
    erased::{self, ByRef, FreshRng, Single},
    graph::NodeRef,
    nodes::{Mapping, Node, Rng, Scalar},
    sealed,
};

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
    type Extract: erased::sealed::ExtractArg<SP>;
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
    type Types: erased::sealed::ExtractArgs<SP>;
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
