//! Compile-time checks of class propagation (run as doctests).
//!
//! The baseline, which compiles:
//!
//! ```
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let i = compute_scalar_infallible("i", &x, |x| Ok(*x));
//!     let a = compute_scalar_attributable("a", (&x, &i), |(x, i)| Ok(*x + *i));
//!     let u = compute_scalar_unattributable("u", (&x, &a), |(x, a)| Ok(*x + *a));
//!     let _ = compute_scalar_unattributable("v", (&i, &a, &u), |(i, a, u)| Ok(*i + *a + *u));
//!     let _ = a.into_unattributable().when(&u);
//! }
//! ```
//!
//! An `Unattributable` argument to an infallible computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x").into_unattributable();
//!     let _ = compute_scalar_infallible("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An `Attributable` argument to an infallible computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x").into_attributable();
//!     let _ = compute_scalar_infallible("i", &x, |x| Ok(*x));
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
//!     let _: Infallible<Scalar<SP, u64>> = x.into();
//! }
//! ```
//!
//! Depending on a weaker node without casting the node first:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x");
//!     let u = compute_scalar_unattributable("u", &x, |x| Ok(*x));
//!     let _ = x.when(&u);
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
//!     let _ = compute_scalar_infallible("i", &x, |x: &u32| Ok(*x));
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
//!     let _: Infallible<Scalar<SP, u32>> = compute_scalar_infallible("i", &x, |x| Ok(*x));
//! }
//! ```
