//! Builder API: functions that create nodes.
//!
//! The scalar computation constructors are named after the class of the node they return
//! (following the propagation rules for `sf` in the formalism):
//!
//! | constructor                      | arguments          | function error                              | result           |
//! |----------------------------------|--------------------|---------------------------------------------|------------------|
//! | [`compute_scalar_infallible`]     | `Infallible`       | `UnattributableError` (runtime/spurious)    | `Infallible`     |
//! | [`compute_scalar_attributable`]   | `Attributable` (*) | `MaybeAttributableError<ThirdPartyError>`   | `Attributable`   |
//! | [`compute_scalar_unattributable`] | any (*)            | `UnattributableFailure`                     | `Unattributable` |
//!
//! (*) or stronger, implicitly cast.
//!
//! So an infallible function of `Attributable` arguments is created with `compute_scalar_attributable`
//! (it just never returns an attributable error), and an attributable function of `Unattributable` arguments
//! with `compute_scalar_unattributable`, since its failures can no longer be blamed on anyone.

use crate::{
    classes::{Attributable, Infallible, Unattributable},
    entities::{
        Erasable, MaybeAttributableError, SessionParameters, ThirdPartyError, UnattributableError,
        UnattributableFailure,
    },
    functions::{AttributableArgs, ExtractArgs, InfallibleArgs, ScalarFunction, UnattributableArgs, erase_scalar_fn},
    nodes::{Scalar, ScalarKind},
};

type Refs<'a, A> = <A as ExtractArgs>::Refs<'a>;

/// A `public-data` leaf: a public input of the protocol.
#[must_use]
pub fn public_input<SP: SessionParameters, T: Erasable>(name: &str) -> Infallible<Scalar<SP, T>> {
    Infallible(Scalar::new(ScalarKind::PublicInput { name: name.into() }))
}

fn compute_scalar<SP: SessionParameters, R>(
    name: &str,
    args: alloc::vec::Vec<crate::nodes::ScalarRef<SP>>,
    function: ScalarFunction<SP>,
) -> Scalar<SP, R> {
    Scalar::new(ScalarKind::Compute {
        name: name.into(),
        function,
        args,
    })
}

/// `sf-inf(s...) -> s` with `Infallible` arguments.
pub fn compute_scalar_infallible<SP, A, R, F>(name: &str, args: A, function: F) -> Infallible<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: InfallibleArgs<SP>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<A::Types, _, _, _>(function));
    Infallible(compute_scalar(name, args.nodes(), function))
}

/// `sf-a(s...) -> s` (or `sf-inf`) with `Attributable` (or stronger) arguments.
pub fn compute_scalar_attributable<SP, A, R, F>(name: &str, args: A, function: F) -> Attributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: AttributableArgs<SP>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, MaybeAttributableError<ThirdPartyError<SP>>>,
{
    let function = ScalarFunction::Attributable(erase_scalar_fn::<A::Types, _, _, _>(function));
    Attributable(compute_scalar(name, args.nodes(), function))
}

/// Any scalar function with arguments of any class.
pub fn compute_scalar_unattributable<SP, A, R, F>(name: &str, args: A, function: F) -> Unattributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: UnattributableArgs<SP>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableFailure>,
{
    let function = ScalarFunction::Unattributable(erase_scalar_fn::<A::Types, _, _, _>(function));
    Unattributable(compute_scalar(name, args.nodes(), function))
}
