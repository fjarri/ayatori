//! Runtime checks of node construction.

use ayatori::dev::{BinaryFormat, TestSessionParams};
use rand_chacha::ChaCha8Rng;

use crate::{compute_scalar_public, public_input};

type SP = TestSessionParams<BinaryFormat, ChaCha8Rng>;

#[test]
fn when_on_fresh_node() {
    let x = public_input::<SP, u64>("x");
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    assert!(y.when(&x).is_ok());
}

#[test]
fn when_on_used_node() {
    let x = public_input::<SP, u64>("x");
    let d = public_input::<SP, u64>("d");
    let _y = compute_scalar_public("y", &x, |x| Ok(*x));
    let error = x.when(&d).unwrap_err();
    assert!(alloc::format!("{error}").contains("already used"));
}

#[test]
fn when_on_node_used_as_dependency() {
    let x = public_input::<SP, u64>("x");
    let d = public_input::<SP, u64>("d");
    let y = compute_scalar_public("y", (), |()| Ok(1u64));
    let _y = y.when(&x).unwrap();
    assert!(x.when(&d).is_err());
}
