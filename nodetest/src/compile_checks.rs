//! Compile-time checks of class propagation (run as doctests).
//!
//! The baseline, which compiles:
//!
//! ```
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() -> Result<(), RuntimeError> {
//!     let x = public_input::<SP, u64>("x");
//!     let i = compute_scalar_public("i", &x, |x| Ok(*x));
//!     let a = compute_scalar_attributable("a", (&x, &i), |(x, i)| Ok(*x + *i));
//!     let u = compute_scalar_unattributable("u", (&x, &a), |(x, a)| Ok(*x + *a));
//!     let _ = compute_scalar_unattributable("v", (&i, &a, &u), |(i, a, u)| Ok(*i + *a + *u));
//!     let p = compute_scalar_public("p", (), |()| Ok(1u64));
//!     let _: Attributable<_> = p.when(&a)?;
//!     let q = compute_scalar_attributable("q", (), |()| Ok(1u64));
//!     let _: Unattributable<_> = q.when(&u)?;
//!     let _: Unattributable<_> = i.cast::<Unatt>();
//!     Ok(())
//! }
//! ```
//!
//! An `Unattributable` argument to a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x").into_unattributable();
//!     let _ = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An `Attributable` argument to a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x").into_attributable();
//!     let _ = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An `Unattributable` argument (in a tuple) to an attributable computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let u = compute_scalar_unattributable("u", &x, |x| Ok(*x));
//!     let _ = compute_scalar_attributable("a", (&x, &u), |(x, u)| Ok(*x + *u));
//! }
//! ```
//!
//! Casting to a stronger class:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x").into_unattributable();
//!     let _ = x.cast::<Pub>();
//! }
//! ```
//!
//! A dependency on a weaker node weakens the node:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let u = compute_scalar_unattributable("u", &x, |x| Ok(*x));
//!     let _: Public<_> = x.when(&u).unwrap();
//! }
//! ```
//!
//! A function that expects a different argument type:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let _ = compute_scalar_public("i", &x, |x: &u32| Ok(*x));
//! }
//! ```
//!
//! Using the result as a different type:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let _: Public<Scalar<SP, u32>> = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! Defining a new class (the class traits are sealed):
//!
//! ```compile_fail
//! use nodetest::*;
//!
//! struct Mine;
//! impl Class for Mine {}
//! ```
//!
//! Extending the class order with a user type (allowed by the orphan rules, rejected by sealing):
//!
//! ```compile_fail
//! use nodetest::*;
//!
//! struct Mine;
//! impl AtLeast<Mine> for Unatt {}
//! ```
//!
//! Implementing the argument traits:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! struct Laundered<SP: SessionParameters>(Unattributable<Scalar<SP, u64>>);
//!
//! impl<SP: SessionParameters> ScalarArg<SP, Pub> for Laundered<SP> {
//!     type Item = u64;
//! }
//! ```
