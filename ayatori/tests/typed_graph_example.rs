//! Compile checks for class propagation.
#![allow(unused)]

extern crate alloc;

use alloc::string::String;

use ayatori::protocol_author_api::{
    SessionParameters,
    typed_graph::{
        Att, Node, Pub, Scalar, Unatt, UnattributableFailure, compute_scalar_attributable, compute_scalar_public,
        compute_scalar_unattributable, public_input,
    },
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

pub(crate) fn graph<SP: SessionParameters>() -> Result<Node<Unatt, Scalar<SP, u64>>, UnattributableFailure> {
    let modulus = public_input::<SP, u64>("modulus");
    let text = public_input::<SP, String>("text");

    // Public in, public out; single argument without a tuple.
    let doubled: Node<Pub, Scalar<SP, u64>> = compute_scalar_public("doubled", &modulus, |m| Ok(m.saturating_mul(2)));

    // Attributable accepts public arguments.
    let checked: Node<Att, Scalar<SP, usize>> = compute_scalar_attributable("checked", (&doubled, &text), |(d, t)| {
        Ok(usize::try_from(*d).unwrap_or_default().saturating_add(t.len()))
    });

    // Unattributable accepts everything; no arguments at all is fine too.
    let parsed = compute_scalar_unattributable("parsed", &modulus, nonzero);
    let constant = compute_scalar_unattributable("constant", (), |()| Ok(1u64));

    // Dependencies: the result has the weaker of the two classes.
    let doubled: Node<Pub, _> = doubled.when(&modulus)?;
    let checked: Node<Att, _> = checked.when(&doubled)?;
    let doubled: Node<Unatt, _> = doubled.when(&parsed)?;

    Ok(compute_scalar_unattributable(
        "result",
        (&doubled, &checked, &parsed, &constant),
        |(d, c, p, k)| {
            Ok(d.saturating_add(u64::try_from(*c).unwrap_or_default())
                .saturating_add(*p)
                .saturating_add(*k))
        },
    ))
}
