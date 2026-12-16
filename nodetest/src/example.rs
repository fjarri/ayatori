//! Compile checks for class propagation.

use alloc::string::String;

use crate::{
    Attributable, Infallible, Scalar, Unattributable, UnattributableFailure, When, compute_scalar_attributable,
    compute_scalar_infallible, compute_scalar_unattributable, entities::SessionParameters, public_input,
};

// Plain functions work as well as closures.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "functions receive their arguments by reference"
)]
fn nonzero(x: &u64) -> Result<u64, UnattributableFailure> {
    if *x == 0 {
        Err(UnattributableFailure::Failure("zero".into()))
    } else {
        Ok(*x)
    }
}

pub(crate) fn graph<SP: SessionParameters>() -> Unattributable<Scalar<SP, u64>> {
    let modulus = public_input::<SP, u64>("modulus");
    let text = public_input::<SP, String>("text");

    // Infallible in, infallible out; single argument without a tuple.
    let doubled: Infallible<Scalar<SP, u64>> =
        compute_scalar_infallible("doubled", &modulus, |m| Ok(m.saturating_mul(2)));

    // Attributable accepts infallible arguments.
    let checked: Attributable<Scalar<SP, usize>> =
        compute_scalar_attributable("checked", (&doubled, &text), |(d, t)| {
            Ok(usize::try_from(*d).unwrap_or_default().saturating_add(t.len()))
        });

    // Unattributable accepts everything; no arguments at all is fine too.
    let parsed = compute_scalar_unattributable("parsed", &modulus, nonzero);
    let constant = compute_scalar_unattributable("constant", (), |()| Ok(1u64));

    // Dependencies: the result has the weaker of the two classes.
    let doubled: Infallible<_> = doubled.when(&modulus);
    let checked: Attributable<_> = checked.when(&doubled);
    let doubled: Unattributable<_> = doubled.when(&parsed);

    compute_scalar_unattributable("result", (&doubled, &checked, &parsed, &constant), |(d, c, p, k)| {
        Ok(d.saturating_add(u64::try_from(*c).unwrap_or_default())
            .saturating_add(*p)
            .saturating_add(*k))
    })
}
