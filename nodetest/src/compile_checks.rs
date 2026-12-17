//! Compile-time checks of class propagation (run as doctests).
//!
//! The baseline, which compiles:
//!
//! ```
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use nodetest::*;
//!
//! fn pv_dep<SP: SessionParameters>(x: &Public<Scalar<SP, u64>>) -> Provable<Scalar<SP, u64>> {
//!     compute_scalar_provable("pv_dep", x, |x| Ok(*x))
//! }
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
//!
//!     // The RNG: every call gets a fresh `SP::Rng` by value.
//!     let rng = secret_rng::<SP>();
//!     let s: Opaque<_> = compute_scalar_opaque("s", (&rng, &x), |(rng, x): (SP::Rng, &u64)| {
//!         drop(rng);
//!         Ok(*x)
//!     });
//!     let _: Attributable<_> = compute_scalar_attributable("sa", (&s, &rng), |(s, _rng)| Ok(*s));
//!     let _: Provable<_> = compute_scalar_provable("pv", &x, |x| Ok(*x));
//!
//!     // An opaque dependency only contributes its failures: fail(opq) = prov.
//!     let pd = compute_scalar_provable("pd", (), |()| Ok(1u64));
//!     let _: Provable<_> = pd.when(&s)?;
//!     let pubd = compute_scalar_public("pubd", (), |()| Ok(1u64));
//!     let _: Provable<_> = pubd.when(&s)?;
//!     let sd = compute_scalar_opaque("sd", (), |()| Ok(1u64));
//!     let _: Opaque<_> = sd.when(&pv_dep(&x))?;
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
//!     type Extract = ByRef<u64>;
//! }
//! ```
//!
//! The RNG in a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let _ = compute_scalar_public("p", &rng, |_rng| Ok(1u64));
//! }
//! ```
//!
//! The RNG in a provable computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let _ = compute_scalar_provable("p", &rng, |_rng| Ok(1u64));
//! }
//! ```
//!
//! An opaque node in a provable computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let s = compute_scalar_opaque("s", &rng, |_rng| Ok(1u64));
//!     let _ = compute_scalar_provable("p", &s, |s| Ok(*s));
//! }
//! ```
//!
//! The RNG as a dependency:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let s = compute_scalar_opaque("s", (), |()| Ok(1u64));
//!     let _ = s.when(&rng);
//! }
//! ```
//!
//! The RNG taken by reference:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use nodetest::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let _ = compute_scalar_opaque("s", &rng, |_rng: &SP::Rng| Ok(1u64));
//! }
//! ```
