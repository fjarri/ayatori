//! Compile-time checks of class propagation (run as doctests).
//!
//! The baseline, which compiles:
//!
//! ```
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use ayatori::protocol_author_api::*;
//!
//! fn pv_dep<SP: SessionParameters>(x: &Node<Pub, Scalar<SP, u64>>) -> Node<Prov, Scalar<SP, u64>> {
//!     compute_scalar_provable("pv_dep", x, |x| Ok(*x))
//! }
//!
//! // A generic helper wrapping a constructor: the function type is spelled with `ExtractArgs::Refs`.
//! fn helper<SP, A, F>(name: &str, args: A, function: F) -> Node<Prov, Scalar<SP, u64>>
//! where
//!     SP: SessionParameters,
//!     A: FnArgs<SP, ScalarFn, Prov>,
//!     F: 'static + Send + Sync + for<'a> Fn(<A::Types as ExtractArgs<SP>>::Refs<'a>) -> Result<u64, NonAdversarialError>,
//! {
//!     compute_scalar_provable(name, args, function)
//! }
//!
//! fn graph<SP: SessionParameters>() -> Result<(), RuntimeError> {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let _ = helper("helper", (&x, &x), |(a, b)| Ok(*a + *b));
//!     let i = compute_scalar_public("i", &x, |x| Ok(*x));
//!     let a = compute_scalar_attributable("a", (&x, &i), |(x, i)| Ok(*x + *i));
//!     let u = compute_scalar_unattributable("u", (&x, &a), |(x, a)| Ok(*x + *a));
//!     let _ = compute_scalar_unattributable("v", (&i, &a, &u), |(i, a, u)| Ok(*i + *a + *u));
//!     let p = compute_scalar_public("p", (), |()| Ok(1u64));
//!     let _: Node<Att, _> = p.when(&a)?;
//!     let q = compute_scalar_attributable("q", (), |()| Ok(1u64));
//!     let _: Node<Unatt, _> = q.when(&u)?;
//!     let _: Node<Unatt, _> = i.weaken_to::<Unatt>();
//!
//!     // The RNG: every call gets a fresh `SP::Rng` by value.
//!     let rng = secret_rng::<SP>();
//!     let s: Node<Opq, _> = compute_scalar_opaque("s", (&rng, &x), |(rng, x): (SP::Rng, &u64)| {
//!         drop(rng);
//!         Ok(*x)
//!     });
//!     let _: Node<Att, _> = compute_scalar_attributable("sa", (&s, &rng), |(s, _rng)| Ok(*s));
//!     let _: Node<Prov, _> = compute_scalar_provable("pv", &x, |x| Ok(*x));
//!
//!     // An opaque dependency only contributes its failures: fail(opq) = prov.
//!     let pd = compute_scalar_provable("pd", (), |()| Ok(1u64));
//!     let _: Node<Prov, _> = pd.when(&s)?;
//!     let pubd = compute_scalar_public("pubd", (), |()| Ok(1u64));
//!     let _: Node<Prov, _> = pubd.when(&s)?;
//!     let sd = compute_scalar_opaque("sd", (), |()| Ok(1u64));
//!     let _: Node<Opq, _> = sd.when(&pv_dep(&x))?;
//!     Ok(())
//! }
//! ```
//!
//! An `Unattributable` argument to a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0).weaken_to::<Unatt>();
//!     let _ = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An `Attributable` argument to a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0).weaken_to::<Att>();
//!     let _ = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An `Unattributable` argument (in a tuple) to an attributable computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let u = compute_scalar_unattributable("u", &x, |x| Ok(*x));
//!     let _ = compute_scalar_attributable("a", (&x, &u), |(x, u)| Ok(*x + *u));
//! }
//! ```
//!
//! Casting to a stronger class:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0).weaken_to::<Unatt>();
//!     let _ = x.weaken_to::<Pub>();
//! }
//! ```
//!
//! A dependency on a weaker node weakens the node:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let u = compute_scalar_unattributable("u", &x, |x| Ok(*x));
//!     let _: Node<Pub, _> = x.when(&u).unwrap();
//! }
//! ```
//!
//! A function that expects a different argument type:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let _ = compute_scalar_public("i", &x, |x: &u32| Ok(*x));
//! }
//! ```
//!
//! Using the result as a different type:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let _: Node<Pub, Scalar<SP, u32>> = compute_scalar_public("i", &x, |x| Ok(*x));
//! }
//! ```
//!
//! Defining a new class (the class traits are sealed):
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::*;
//!
//! struct Mine;
//! impl Class for Mine {}
//! ```
//!
//! Extending the class order with a user type (allowed by the orphan rules, rejected by sealing):
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::*;
//!
//! struct Mine;
//! impl WeakensTo<Mine> for Unatt {}
//! ```
//!
//! Implementing the argument traits:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! struct Laundered<SP: SessionParameters>(Node<Unatt, Scalar<SP, u64>>);
//!
//! impl<SP: SessionParameters> FnArg<SP, ScalarFn, Pub> for Laundered<SP> {
//!     type Extract = <Node<Pub, Scalar<SP, u64>> as FnArg<SP, ScalarFn, Pub>>::Extract;
//! }
//! ```
//!
//! Implementing `ExtractArgs`:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
//!
//! struct Mine;
//!
//! impl<SP: SessionParameters> ExtractArgs<SP> for Mine {
//!     type Refs<'a> = &'a u64;
//! }
//! ```
//!
//! The RNG in a public computation:
//!
//! ```compile_fail
//! use ayatori::protocol_author_api::SessionParameters;
//! use ayatori::protocol_author_api::*;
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
//! use ayatori::protocol_author_api::*;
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
//! use ayatori::protocol_author_api::*;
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
//! use ayatori::protocol_author_api::*;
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
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let _ = compute_scalar_opaque("s", &rng, |_rng: &SP::Rng| Ok(1u64));
//! }
//! ```
//!
//! # Mappings and messages
//!
//! The RNG example from the formalism, with every class annotated (compiles):
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SenderError, SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn rng_protocol<SP: SessionParameters>(
//!     all_parties: &BTreeSet<SP::Verifier>,
//! ) -> Result<Node<Opq, Scalar<SP, u64>>, RuntimeError> {
//!     let modulus = public_input::<SP, u64>("modulus", 0);
//!     let rng = secret_rng::<SP>();
//!     let (x_out, x_in) = broadcast_message::<SP, u64>("x");
//!
//!     let my_x: Node<Opq, _> = compute_scalar_opaque("my_x", (&rng, &modulus), |(_rng, m): (SP::Rng, &u64)| Ok(*m - 1));
//!     let sent_x: Node<Prov, _> = x_out.send(&my_x, all_parties);
//!     let x: Node<Prov, _> = x_in.receive();
//!     let x_valid: Node<Prov, _> = compute_mapping_provable("x_valid", (&modulus, &x), |_id, (m, x)| {
//!         if x < m { Ok(*x) } else { Err(SenderError::new("out of range").into()) }
//!     });
//!     let xs: Node<Opq, _> = collect(&x_valid, &ThresholdGroup::new(all_parties));
//!     let result: Node<Opq, _> = compute_scalar_opaque("result", (&modulus, &xs), |(m, xs)| {
//!         Ok(xs.values().fold(0, |acc, x| (acc + x) % m))
//!     });
//!     result.when(&sent_x)
//! }
//!
//! fn other_rules<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) -> Result<(), RuntimeError> {
//!     let modulus = public_input::<SP, u64>("modulus", 0);
//!     let key = secret_input::<SP, u64>("key");
//!     let rng = secret_rng::<SP>();
//!     let group = ThresholdGroup::new(all_parties);
//!
//!     // Mapping functions take scalars (including the RNG) and mappings in any order, and receive the entry ID.
//!     let shares: Node<Opq, Mapping<SP, u64>> =
//!         compute_mapping_opaque("shares", (&key, &rng), |_id, (k, _rng): (&u64, SP::Rng)| Ok(*k));
//!     let public_m: Node<Pub, _> = compute_mapping_public("public_m", &modulus, |_id, m| Ok(*m));
//!
//!     // Direct messages; sending an opaque mapping gives a provable `sent` (fail(opq) = prov).
//!     let (s_out, s_in) = direct_message::<SP, u64>("shares");
//!     let sent_shares: Node<Prov, Sent<SP>> = s_out.send(&shares, all_parties);
//!     let received: Node<Prov, _> = s_in.receive();
//!
//!     // mf-a with an opaque argument is only attributable; mf-u is unattributable.
//!     let checked: Node<Att, _> = compute_mapping_attributable("checked", (&key, &received), |_id, (k, r)| {
//!         if r == k { Ok(*r) } else { Err(SenderError::new("mismatch").into()) }
//!     });
//!     let _: Node<Unatt, _> = compute_mapping_unattributable("u", &checked, |_id, c| Ok(*c));
//!
//!     // Collect keeps the class, except `prov` becomes `opq`.
//!     let _: Node<Pub, _> = collect(&public_m, &group);
//!     let _: Node<Att, _> = collect(&checked, &group);
//!     let _: Node<Opq, _> = collect_into("again", &received, &group);
//!
//!     // Sending an attributable value gives an attributable `sent`.
//!     let (c_out, _c_in) = broadcast_message::<SP, u64>("c");
//!     let c = compute_scalar_attributable("c", (), |()| Ok(1u64));
//!     let sent_c: Node<Att, Sent<SP>> = c_out.send(&c, all_parties);
//!
//!     // `sent` nodes as dependencies, and dependencies of mappings and `sent` nodes.
//!     let d: Node<Prov, _> = compute_scalar_provable("d", (), |()| Ok(1u64)).when(&sent_shares)?;
//!     let _: Node<Att, _> = compute_mapping_provable("m", &d, |_id, d| Ok(*d)).when(&sent_c)?;
//!     let (e_out, _e_in) = broadcast_message::<SP, u64>("e");
//!     let _: Node<Att, Sent<SP>> = e_out.send(&d, all_parties).when(&sent_c)?;
//!
//!     // Forwarding.
//!     let (f_out, f_in) = direct_message::<SP, u64>("f");
//!     let _ = f_out.send(&shares, all_parties);
//!     let fwd: Node<Prov, Forwardable<SP, u64>> = f_in.receive_forwardable();
//!     let unpacked: Node<Prov, Mapping<SP, u64>> = fwd.unpack();
//!     let _: Node<Opq, _> = collect(&unpacked, &group);
//!     let (fw_out, fw_in) = forwarded_message::<SP, u64>("f-echo");
//!     let _: Node<Prov, Sent<SP>> = fw_out.send(&fwd, all_parties, all_parties);
//!     let echoes: ForwardedMessages<SP, u64> = fw_in.receive("f", all_parties);
//!     let echoes_all: Node<Prov, Mapping<SP, Collection<SP, u64>>> = echoes.collect(&group);
//!     let _: Node<Prov, Mapping<SP, Collection<SP, u64>>> = echoes.collect_into("some", &group);
//!     let _: Node<Prov, _> = compute_mapping_provable("echo_check", &echoes_all, |_id, e| Ok(e.len()));
//!
//!     // `first-of` is available when either of its dependencies is, and only usable as a dependency.
//!     let either: Node<Att, Sent<SP>> = first_of(&sent_c, &sent_shares);
//!     let _: Node<Att, _> = compute_scalar_public("after", (), |()| Ok(1u64)).when(&either)?;
//!     Ok(())
//! }
//! ```
//!
//! A mapping argument to a scalar function:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let (_out, x_in) = broadcast_message::<SP, u64>("x");
//!     let x = x_in.receive();
//!     let _ = compute_scalar_provable("s", &x, |x| Ok(*x));
//! }
//! ```
//!
//! An opaque argument (the RNG) to a provable mapping function:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let rng = secret_rng::<SP>();
//!     let _ = compute_mapping_provable("m", &rng, |_id, _rng: SP::Rng| Ok(1u64));
//! }
//! ```
//!
//! A collected provable mapping is not provable:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let (_out, x_in) = broadcast_message::<SP, u64>("x");
//!     let x = x_in.receive();
//!     let _: Node<Prov, _> = collect(&x, &ThresholdGroup::new(all_parties));
//! }
//! ```
//!
//! Sending the RNG:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let rng = secret_rng::<SP>();
//!     let (out, _in) = broadcast_message::<SP, u64>("x");
//!     let _ = out.send(&rng, all_parties);
//! }
//! ```
//!
//! Sending a value of the wrong type:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let x = public_input::<SP, u32>("x", 0);
//!     let (out, _in) = broadcast_message::<SP, u64>("x");
//!     let _ = out.send(&x, all_parties);
//! }
//! ```
//!
//! Broadcasting a mapping:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let m = compute_mapping_public("m", (), |_id, ()| Ok(1u64));
//!     let (out, _in) = broadcast_message::<SP, u64>("x");
//!     let _ = out.send(&m, all_parties);
//! }
//! ```
//!
//! Using a channel half twice:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let (_out, x_in) = broadcast_message::<SP, u64>("x");
//!     let _ = x_in.receive();
//!     let _ = x_in.receive();
//! }
//! ```
//!
//! A `sent` node of an opaque value is not opaque (it is provable):
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let s = compute_scalar_opaque("s", (), |()| Ok(1u64));
//!     let (out, _in) = broadcast_message::<SP, u64>("x");
//!     let _: Node<Opq, Sent<SP>> = out.send(&s, all_parties);
//! }
//! ```
//!
//! A mapping as a dependency:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let m = compute_mapping_public("m", (), |_id, ()| Ok(1u64));
//!     let s = compute_scalar_public("s", (), |()| Ok(1u64));
//!     let _ = s.when(&m);
//! }
//! ```
//!
//! A `sent` node as a function argument:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let s = compute_scalar_public("s", (), |()| Ok(1u64));
//!     let (out, _in) = broadcast_message::<SP, u64>("x");
//!     let sent = out.send(&s, all_parties);
//!     let _ = compute_scalar_provable("t", &sent, |_| Ok(1u64));
//! }
//! ```
//!
//! Forwarding an ordinary mapping:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) {
//!     let (_out, x_in) = direct_message::<SP, u64>("x");
//!     let x = x_in.receive();
//!     let (out, _in) = forwarded_message::<SP, u64>("x-echo");
//!     let _ = out.send(&x, all_parties, all_parties);
//! }
//! ```
//!
//! A forwardable node as a function argument:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let (_out, x_in) = direct_message::<SP, u64>("x");
//!     let fwd = x_in.receive_forwardable();
//!     let _ = compute_mapping_provable("m", &fwd, |_id, x: &u64| Ok(*x));
//! }
//! ```
//!
//! # Forks and merges
//!
//! The error-round example from the formalism, with every class annotated (compiles):
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SenderError, SessionParameters, ThresholdGroup};
//! use ayatori::protocol_author_api::*;
//!
//! fn error_round<SP: SessionParameters>(
//!     all_parties: &BTreeSet<SP::Verifier>,
//! ) -> Result<Node<Opq, Scalar<SP, MergedValue<u64, u64>>>, RuntimeError> {
//!     let modulus = public_input::<SP, u64>("modulus", 0);
//!     let secret = secret_input::<SP, u64>("secret");
//!     let group = ThresholdGroup::new(all_parties);
//!     let (_x_out, x_in) = broadcast_message::<SP, u64>("x");
//!     let (proof_out, proof_in) = broadcast_message::<SP, u64>("proof");
//!
//!     let x: Node<Prov, _> = x_in.receive();
//!     let xs: Node<Opq, _> = collect(&x, &group);
//!     let (ok, bad): (Node<Opq, _>, Node<Opq, _>) = compute_fork_opaque(["check", "ok", "bad"], &xs, |xs| {
//!         let sum = xs.values().sum::<u64>();
//!         Ok(if sum != 0 { Either::Left(sum) } else { Either::Right(()) })
//!     })
//!     .outputs();
//!     let proof: Node<Opq, _> = compute_scalar_opaque("proof", &secret, |s| Ok(*s)).when(&bad)?;
//!     let sent_proof: Node<Prov, _> = proof_out.send(&proof, all_parties);
//!     let proofs: Node<Prov, _> = proof_in.receive();
//!     let verified: Node<Prov, _> =
//!         compute_mapping_provable("verified", (&modulus, &x, &proofs), |_id, (m, x, p)| {
//!             if (x + p) % m == 0 { Ok(()) } else { Err(SenderError::new("invalid proof").into()) }
//!         })
//!         .when(&bad)?;
//!     let all_ok: Node<Opq, _> = collect(&verified, &group);
//!     let resolved: Node<Opq, _> = compute_scalar_opaque("resolved", &all_ok, |_| Ok(0u64)).when(&sent_proof)?;
//!     merge(&ok, &resolved)
//! }
//!
//! fn classes<SP: SessionParameters>() -> Result<(), RuntimeError> {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let (l, r): (Node<Att, _>, Node<Att, _>) =
//!         compute_fork_attributable(["f", "l", "r"], &x, |x| Ok(Either::<u64, u64>::Left(*x))).outputs();
//!     let r2: Node<Unatt, _> = compute_scalar_unattributable("r2", &r, |r| Ok(*r));
//!     let _: Node<Unatt, Scalar<SP, MergedValue<u64, u64>>> = merge(&l, &r2)?;
//!     let (pl, pr): (Node<Pub, _>, Node<Pub, _>) =
//!         compute_fork_public(["g", "gl", "gr"], &x, |x| Ok(Either::<u64, u64>::Right(*x))).outputs();
//!     let pr2: Node<Prov, _> = compute_scalar_provable("pr2", &pr, |r| Ok(*r));
//!     let _: Node<Prov, _> = merge(&pl, &pr2)?;
//!
//!     // Dependencies of the fork function itself apply to both outputs.
//!     let d = compute_scalar_attributable("d", (), |()| Ok(1u64));
//!     let (dl, dr): (Node<Att, _>, Node<Att, _>) =
//!         compute_fork_public(["h", "hl", "hr"], &x, |x| Ok(Either::<u64, u64>::Left(*x))).when(&d)?.outputs();
//!     Ok(())
//! }
//! ```
//!
//! A merge is not stronger than its weakest argument:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() -> Result<(), RuntimeError> {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let (l, r) = compute_fork_public(["f", "l", "r"], &x, |x| Ok(Either::<u64, u64>::Left(*x))).outputs();
//!     let r2 = compute_scalar_provable("r2", &r, |r| Ok(*r));
//!     let _: Node<Pub, _> = merge(&l, &r2)?;
//!     Ok(())
//! }
//! ```
//!
//! Merging a scalar with a `sent` node:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>(all_parties: &BTreeSet<SP::Verifier>) -> Result<(), RuntimeError> {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let (l, r) = compute_fork_public(["f", "l", "r"], &x, |x| Ok(Either::<u64, u64>::Left(*x))).outputs();
//!     let (out, _in) = broadcast_message::<SP, u64>("m");
//!     let sent = out.send(&r, all_parties);
//!     let _ = merge(&l, &sent)?;
//!     Ok(())
//! }
//! ```
//!
//! A mapping argument to a fork:
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let m = compute_mapping_public("m", (), |_id, ()| Ok(1u64));
//!     let _ = compute_fork_public(["f", "l", "r"], &m, |m| Ok(Either::<u64, u64>::Left(*m)));
//! }
//! ```
//!
//! A fallible fork with provable arguments (only `fork-inf` keeps provability):
//!
//! ```compile_fail
//! use std::collections::BTreeSet;
//!
//! use ayatori::protocol_author_api::{RuntimeError, SessionParameters};
//! use ayatori::protocol_author_api::*;
//!
//! fn graph<SP: SessionParameters>() {
//!     let x = public_input::<SP, u64>("x", 0);
//!     let _ = compute_fork_provable(["f", "l", "r"], &x, |x| {
//!         Err::<Either<u64, u64>, _>(UnattributableFailure::Failure("no".into()))
//!     });
//! }
//! ```
