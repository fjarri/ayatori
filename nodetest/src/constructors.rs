//! Builder API: functions that create nodes.
//!
//! The scalar computation constructors are named after the class of the node they return
//! (following the propagation rules for `sf` in the formalism):
//!
//! | constructor                       | arguments   | function error                              | result  |
//! |-----------------------------------|-------------|---------------------------------------------|---------|
//! | [`compute_scalar_public`]         | `Pub`       | `UnattributableError` (runtime/spurious)    | `Pub`   |
//! | [`compute_scalar_provable`]       | `Prov` (*)  | `UnattributableError` (runtime/spurious)    | `Prov`  |
//! | [`compute_scalar_secret`]         | `Sec` (*)   | `UnattributableError` (runtime/spurious)    | `Sec`   |
//! | [`compute_scalar_attributable`]   | `Att` (*)   | `MaybeAttributableError<ThirdPartyError>`   | `Att`   |
//! | [`compute_scalar_unattributable`] | any (*)     | `UnattributableFailure`                     | `Unatt` |
//!
//! (*) or stronger, implicitly cast.
//!
//! There are no fallible provable scalar functions: as the formalism says, a fallible `sf` is never provable
//! (provability is only created by `mf-a`), so `compute_scalar_provable` and `compute_scalar_secret`
//! take infallible functions only.
//!
//! The "public in, public out" rule is covered by [`compute_scalar_public`]: any function of public arguments
//! goes there, and its failures are reported as runtime errors.
//!
//! An infallible function of `Attributable` arguments is created with `compute_scalar_attributable`
//! (it just never returns an attributable error), and an attributable function of `Unattributable` arguments
//! with `compute_scalar_unattributable`, since its failures can no longer be blamed on anyone.

use crate::{
    classes::{Att, Attributable, Classified, Prov, Provable, Pub, Public, Sec, Secret, Unatt, Unattributable},
    entities::{
        Erasable, MaybeAttributableError, SessionParameters, ThirdPartyError, UnattributableError,
        UnattributableFailure,
    },
    functions::{ExtractArgs, ScalarArgs, ScalarFunction, erase_scalar_fn},
    nodes::{Rng, Scalar, ScalarKind},
};

type Refs<'a, A> = <A as ExtractArgs>::Refs<'a>;

/// A `public-data` leaf: a public input of the protocol.
#[must_use]
pub fn public_input<SP: SessionParameters, T: Erasable>(name: &str) -> Public<Scalar<SP, T>> {
    Classified::new(Scalar::new(ScalarKind::PublicInput { name: name.into() }))
}

/// The session's RNG.
///
/// A stand-in for the RNG node that will be passed to `build()`.
/// It is secret data, so it has the class [`Sec`] (`p'`).
#[must_use]
pub fn secret_rng<SP: SessionParameters>() -> Secret<Rng<SP>> {
    Classified::new(Rng::new("rng"))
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

/// `sf(s...) -> s` with `Public` arguments ("public in, public out").
///
/// A function of public data alone cannot fail because of another party's behaviour,
/// so any failure here is a runtime error (or a spurious one).
pub fn compute_scalar_public<SP, A, R, F>(name: &str, args: A, function: F) -> Public<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: ScalarArgs<SP, Pub>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<A::Types, _, _, _>(function));
    Classified::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-inf(s...) -> s` with `Provable` (or stronger) arguments.
pub fn compute_scalar_provable<SP, A, R, F>(name: &str, args: A, function: F) -> Provable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: ScalarArgs<SP, Prov>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<A::Types, _, _, _>(function));
    Classified::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-inf(s...) -> s` with `Secret` (or stronger) arguments, e.g. using the RNG or other secret data.
pub fn compute_scalar_secret<SP, A, R, F>(name: &str, args: A, function: F) -> Secret<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: ScalarArgs<SP, Sec>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<A::Types, _, _, _>(function));
    Classified::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-a(s...) -> s` (or `sf-inf`) with `Attributable` (or stronger) arguments.
pub fn compute_scalar_attributable<SP, A, R, F>(name: &str, args: A, function: F) -> Attributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: ScalarArgs<SP, Att>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, MaybeAttributableError<ThirdPartyError<SP>>>,
{
    let function = ScalarFunction::Attributable(erase_scalar_fn::<A::Types, _, _, _>(function));
    Classified::new(compute_scalar(name, args.nodes(), function))
}

/// Any scalar function with arguments of any class.
pub fn compute_scalar_unattributable<SP, A, R, F>(name: &str, args: A, function: F) -> Unattributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: ScalarArgs<SP, Unatt>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, A::Types>) -> Result<R, UnattributableFailure>,
{
    let function = ScalarFunction::Unattributable(erase_scalar_fn::<A::Types, _, _, _>(function));
    Classified::new(compute_scalar(name, args.nodes(), function))
}
