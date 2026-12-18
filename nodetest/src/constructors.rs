//! Builder API: functions that create nodes.
//!
//! The computation constructors are named after the class of the node they return
//! (following the propagation rules for `sf` and `mf` in the formalism).
//!
//! Scalar functions (`sf`):
//!
//! | constructor                       | arguments   | function error                              | result  |
//! |-----------------------------------|-------------|---------------------------------------------|---------|
//! | [`compute_scalar_public`]         | `Pub`       | `NonAdversarialError` (runtime/spurious)    | `Pub`   |
//! | [`compute_scalar_provable`]       | `Prov` (*)  | `NonAdversarialError` (runtime/spurious)    | `Prov`  |
//! | [`compute_scalar_opaque`]         | `Opq` (*)   | `NonAdversarialError` (runtime/spurious)    | `Opq`   |
//! | [`compute_scalar_attributable`]   | `Att` (*)   | `MaybeAttributableError<ThirdPartyError>`   | `Att`   |
//! | [`compute_scalar_unattributable`] | any (*)     | `UnattributableFailure`                     | `Unatt` |
//!
//! Mapping functions (`mf`), which also receive the ID of the entry being computed:
//!
//! | constructor                        | arguments   | function error                              | result  |
//! |------------------------------------|-------------|---------------------------------------------|---------|
//! | [`compute_mapping_public`]         | `Pub`       | `NonAdversarialError` (runtime/spurious)    | `Pub`   |
//! | [`compute_mapping_provable`]       | `Prov` (*)  | `MaybeAttributableError<SenderError>`       | `Prov`  |
//! | [`compute_mapping_opaque`]         | `Opq` (*)   | `NonAdversarialError` (runtime/spurious)    | `Opq`   |
//! | [`compute_mapping_attributable`]   | `Att` (*)   | `MaybeAttributableError<SenderError>`       | `Att`   |
//! | [`compute_mapping_unattributable`] | any (*)     | `UnattributableFailure`                     | `Unatt` |
//!
//! (*) or stronger, implicitly cast.
//!
//! Forks (`compute_fork_*`) follow the same rules as scalar functions, with the function returning
//! an [`Either`] instead of a value.
//!
//! There are no fallible provable scalar functions: as the formalism says, a fallible `sf` is never provable
//! (provability is only created by `mf-a`), so `compute_scalar_provable` and `compute_scalar_opaque`
//! take infallible functions only. For mappings, `mf-a` with reproducible arguments (`prov` or stronger)
//! is provable, so `compute_mapping_provable` takes attributable functions; with an `opq` argument
//! an `mf-a` is only attributable, so `compute_mapping_opaque` takes infallible functions only.
//!
//! The "public in, public out" rule is covered by `compute_*_public`: any function of public arguments
//! goes there, and its failures are reported as runtime errors.
//!
//! An infallible function of `Attributable` arguments is created with `compute_*_attributable`
//! (it just never returns an attributable error), and an attributable function of `Unattributable` arguments
//! with `compute_*_unattributable`, since its failures can no longer be blamed on anyone.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::{
    classes::{
        Att, Attributable, Class, Collected, Node, Opaque, Opq, Prov, Provable, Pub, Public, Unatt, Unattributable,
        Weakest,
    },
    entities::{
        Either, Erasable, MaybeAttributableError, NonAdversarialError, PartyGroup, RuntimeError, SenderError,
        SessionParameters, ThirdPartyError, UnattributableFailure,
    },
    functions::{
        ExtractArgs, FnArgs, MappingFn, MappingFunction, ScalarFn, ScalarFunction, erase_fork_fn, erase_mapping_fn,
        erase_scalar_fn,
    },
    nodes::{Mapping, NodeKind, NodeRef, Rng, Scalar, Sent, Side, mutually_exclusive},
};

type Refs<'a, SP, A> = <A as ExtractArgs<SP>>::Refs<'a>;

// ---------------------------------------------------------------------------------------------------------------------
// Leaves
// ---------------------------------------------------------------------------------------------------------------------

/// A `public-data` leaf: a public input of the protocol.
#[must_use]
pub fn public_input<SP: SessionParameters, T: Erasable>(name: &str) -> Public<Scalar<SP, T>> {
    Node::new(Scalar::new(name, NodeKind::PublicInput))
}

/// A `secret-data` leaf: a secret input of the protocol (e.g. a key share).
///
/// A stand-in for the secret inputs that will be passed to `build()`.
#[must_use]
pub fn secret_input<SP: SessionParameters, T: Erasable>(name: &str) -> Opaque<Scalar<SP, T>> {
    Node::new(Scalar::new(name, NodeKind::SecretInput))
}

/// The session's RNG.
///
/// A stand-in for the RNG node that will be passed to `build()`.
/// It is secret data, so it has the class [`Opq`] (`opq`, opaque).
#[must_use]
pub fn secret_rng<SP: SessionParameters>() -> Opaque<Rng<SP>> {
    Node::new(Rng::new("rng"))
}

// ---------------------------------------------------------------------------------------------------------------------
// Scalar functions
// ---------------------------------------------------------------------------------------------------------------------

fn compute_scalar<SP: SessionParameters, R>(
    name: &str,
    args: Vec<NodeRef<SP>>,
    function: ScalarFunction<SP>,
) -> Scalar<SP, R> {
    Scalar::new(name, NodeKind::ComputeScalar { function, args })
}

/// `sf(s...) -> s` with `Public` arguments ("public in, public out").
///
/// A function of public data alone cannot fail because of another party's behaviour,
/// so any failure here is a runtime error (or a spurious one).
pub fn compute_scalar_public<SP, A, R, F>(name: &str, args: A, function: F) -> Public<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Pub>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-inf(s...) -> s` with `Provable` (or stronger) arguments.
pub fn compute_scalar_provable<SP, A, R, F>(name: &str, args: A, function: F) -> Provable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Prov>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-inf(s...) -> s` with `Opaque` (or stronger) arguments, e.g. using the RNG or other secret data.
pub fn compute_scalar_opaque<SP, A, R, F>(name: &str, args: A, function: F) -> Opaque<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Opq>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_scalar_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_scalar(name, args.nodes(), function))
}

/// `sf-a(s...) -> s` (or `sf-inf`) with `Attributable` (or stronger) arguments.
pub fn compute_scalar_attributable<SP, A, R, F>(name: &str, args: A, function: F) -> Attributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Att>,
    R: Erasable,
    F: 'static
        + Send
        + Sync
        + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, MaybeAttributableError<ThirdPartyError<SP>>>,
{
    let function = ScalarFunction::Attributable(erase_scalar_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_scalar(name, args.nodes(), function))
}

/// Any scalar function with arguments of any class.
pub fn compute_scalar_unattributable<SP, A, R, F>(name: &str, args: A, function: F) -> Unattributable<Scalar<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Unatt>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<R, UnattributableFailure>,
{
    let function = ScalarFunction::Unattributable(erase_scalar_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_scalar(name, args.nodes(), function))
}

// ---------------------------------------------------------------------------------------------------------------------
// Forks and merges
// ---------------------------------------------------------------------------------------------------------------------

/// The two outputs of a fork, both of class `C`.
pub type Forked<C, SP, L, R> = (Node<C, Scalar<SP, L>>, Node<C, Scalar<SP, R>>);

fn compute_fork<SP: SessionParameters, C: Class, L, R>(
    names: [&str; 3],
    args: Vec<NodeRef<SP>>,
    function: ScalarFunction<SP>,
) -> Forked<C, SP, L, R> {
    let [name, left_name, right_name] = names;
    let fork = NodeRef::new(name, NodeKind::Fork { function, args });
    let left = Scalar::new(
        left_name,
        NodeKind::ForkOutput {
            fork: fork.clone(),
            side: Side::Left,
        },
    );
    let right = Scalar::new(
        right_name,
        NodeKind::ForkOutput {
            fork,
            side: Side::Right,
        },
    );
    (Node::new(left), Node::new(right))
}

/// `left | right = fork(s...)` with `Public` arguments ("public in, public out").
///
/// `names` are the names of the fork itself, its left output, and its right output.
/// Only the output corresponding to the returned [`Either`] variant is created.
pub fn compute_fork_public<SP, A, L, R, F>(names: [&str; 3], args: A, function: F) -> Forked<Pub, SP, L, R>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Pub>,
    L: Erasable,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<Either<L, R>, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_fork_fn::<SP, A::Types, _, _, _, _>(function));
    compute_fork(names, args.nodes(), function)
}

/// `fork-inf(s...)` with `Provable` (or stronger) arguments.
pub fn compute_fork_provable<SP, A, L, R, F>(names: [&str; 3], args: A, function: F) -> Forked<Prov, SP, L, R>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Prov>,
    L: Erasable,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<Either<L, R>, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_fork_fn::<SP, A::Types, _, _, _, _>(function));
    compute_fork(names, args.nodes(), function)
}

/// `fork-inf(s...)` with `Opaque` (or stronger) arguments.
pub fn compute_fork_opaque<SP, A, L, R, F>(names: [&str; 3], args: A, function: F) -> Forked<Opq, SP, L, R>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Opq>,
    L: Erasable,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<Either<L, R>, NonAdversarialError>,
{
    let function = ScalarFunction::Infallible(erase_fork_fn::<SP, A::Types, _, _, _, _>(function));
    compute_fork(names, args.nodes(), function)
}

/// `fork-a(s...)` (or `fork-inf`) with `Attributable` (or stronger) arguments.
pub fn compute_fork_attributable<SP, A, L, R, F>(names: [&str; 3], args: A, function: F) -> Forked<Att, SP, L, R>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Att>,
    L: Erasable,
    R: Erasable,
    F: 'static
        + Send
        + Sync
        + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<Either<L, R>, MaybeAttributableError<ThirdPartyError<SP>>>,
{
    let function = ScalarFunction::Attributable(erase_fork_fn::<SP, A::Types, _, _, _, _>(function));
    compute_fork(names, args.nodes(), function)
}

/// Any fork function with arguments of any class.
pub fn compute_fork_unattributable<SP, A, L, R, F>(names: [&str; 3], args: A, function: F) -> Forked<Unatt, SP, L, R>
where
    SP: SessionParameters,
    A: FnArgs<SP, ScalarFn, Unatt>,
    L: Erasable,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(Refs<'a, SP, A::Types>) -> Result<Either<L, R>, UnattributableFailure>,
{
    let function = ScalarFunction::Unattributable(erase_fork_fn::<SP, A::Types, _, _, _, _>(function));
    compute_fork(names, args.nodes(), function)
}

/// The result of [`merge`], of class `C`.
pub type Merged<C, SP, L, R> = Node<C, Scalar<SP, Either<L, R>>>;

fn merge_impl<SP: SessionParameters>(left: NodeRef<SP>, right: NodeRef<SP>) -> Result<NodeRef<SP>, RuntimeError> {
    let name = format!("merged|{}-or-{}", left.node().name, right.node().name);
    if !mutually_exclusive(&left, &right) {
        return Err(RuntimeError::new(format!(
            "Cannot create `{name}`: the arguments are not mutually exclusive \
            (there is no fork such that one argument requires its left output, and the other its right output)"
        )));
    }
    Ok(NodeRef::new(name, NodeKind::Merge { left, right }))
}

/// `merge(s, s) -> s`: joins the two paths of a fork back together.
///
/// The value is `Left` or `Right` depending on which argument was computed.
/// The class is the weakest of the two arguments' classes.
///
/// Fails if the arguments are not mutually exclusive: there must be a fork such that one argument
/// can only be computed if its left output is created, and the other if its right output is created.
pub fn merge<SP, C1, C2, L, R>(
    left: &Node<C1, Scalar<SP, L>>,
    right: &Node<C2, Scalar<SP, R>>,
) -> Result<Merged<C1::Output, SP, L, R>, RuntimeError>
where
    SP: SessionParameters,
    C1: Weakest<C2>,
    C2: Class,
{
    merge_impl(left.node.node.clone(), right.node.node.clone()).map(|node| Node::new(Scalar::from_node(node)))
}

/// `merge(sent, sent) -> sent`: available as soon as the send on either path has happened.
///
/// Same rules as for [`merge`].
pub fn merge_sent<SP, C1, C2>(
    left: &Node<C1, Sent<SP>>,
    right: &Node<C2, Sent<SP>>,
) -> Result<Node<C1::Output, Sent<SP>>, RuntimeError>
where
    SP: SessionParameters,
    C1: Weakest<C2>,
    C2: Class,
{
    merge_impl(left.node.node.clone(), right.node.node.clone()).map(|node| Node::new(Sent { node }))
}

// ---------------------------------------------------------------------------------------------------------------------
// Mapping functions
// ---------------------------------------------------------------------------------------------------------------------

fn compute_mapping<SP: SessionParameters, R>(
    name: &str,
    args: Vec<NodeRef<SP>>,
    function: MappingFunction<SP>,
) -> Mapping<SP, R> {
    Mapping::new(name, NodeKind::ComputeMapping { function, args })
}

/// `mf(s..., m...) -> m` with `Public` arguments ("public in, public out").
///
/// The function is called for every required entry ID, which it receives as the first argument.
pub fn compute_mapping_public<SP, A, R, F>(name: &str, args: A, function: F) -> Public<Mapping<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, MappingFn, Pub>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(&'a SP::Verifier, Refs<'a, SP, A::Types>) -> Result<R, NonAdversarialError>,
{
    let function = MappingFunction::Infallible(erase_mapping_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_mapping(name, args.nodes(), function))
}

/// `mf-a(s..., m...) -> m` (or `mf-inf`) with `Provable` (or stronger) arguments.
///
/// This is where provability is created: if the entry `id` fails, the blame is on `id`,
/// and since all the arguments are reproducible, a verifier can re-run the function on `id`'s messages.
pub fn compute_mapping_provable<SP, A, R, F>(name: &str, args: A, function: F) -> Provable<Mapping<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, MappingFn, Prov>,
    R: Erasable,
    F: 'static
        + Send
        + Sync
        + for<'a> Fn(&'a SP::Verifier, Refs<'a, SP, A::Types>) -> Result<R, MaybeAttributableError<SenderError>>,
{
    let function = MappingFunction::Attributable(erase_mapping_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_mapping(name, args.nodes(), function))
}

/// `mf-inf(s..., m...) -> m` with `Opaque` (or stronger) arguments, e.g. using the RNG or other secret data.
pub fn compute_mapping_opaque<SP, A, R, F>(name: &str, args: A, function: F) -> Opaque<Mapping<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, MappingFn, Opq>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(&'a SP::Verifier, Refs<'a, SP, A::Types>) -> Result<R, NonAdversarialError>,
{
    let function = MappingFunction::Infallible(erase_mapping_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_mapping(name, args.nodes(), function))
}

/// `mf-a(s..., m...) -> m` (or `mf-inf`) with `Attributable` (or stronger) arguments.
pub fn compute_mapping_attributable<SP, A, R, F>(name: &str, args: A, function: F) -> Attributable<Mapping<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, MappingFn, Att>,
    R: Erasable,
    F: 'static
        + Send
        + Sync
        + for<'a> Fn(&'a SP::Verifier, Refs<'a, SP, A::Types>) -> Result<R, MaybeAttributableError<SenderError>>,
{
    let function = MappingFunction::Attributable(erase_mapping_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_mapping(name, args.nodes(), function))
}

/// Any mapping function with arguments of any class.
pub fn compute_mapping_unattributable<SP, A, R, F>(name: &str, args: A, function: F) -> Unattributable<Mapping<SP, R>>
where
    SP: SessionParameters,
    A: FnArgs<SP, MappingFn, Unatt>,
    R: Erasable,
    F: 'static + Send + Sync + for<'a> Fn(&'a SP::Verifier, Refs<'a, SP, A::Types>) -> Result<R, UnattributableFailure>,
{
    let function = MappingFunction::Unattributable(erase_mapping_fn::<SP, A::Types, _, _, _>(function));
    Node::new(compute_mapping(name, args.nodes(), function))
}

// ---------------------------------------------------------------------------------------------------------------------
// Collecting
// ---------------------------------------------------------------------------------------------------------------------

/// The value of a collected mapping.
pub type Collection<SP, T> = BTreeMap<<SP as SessionParameters>::Verifier, T>;

/// `collect(m, Q) -> s`: waits until the IDs present in the mapping form a quorum of `group`,
/// and returns the map of the collected entries.
///
/// The resulting class is given by [`Collected`] (`prov` becomes `opq`).
pub fn collect<SP, C, T>(
    values: &Node<C, Mapping<SP, T>>,
    group: &impl PartyGroup<SP::Verifier>,
) -> Node<C::Output, Scalar<SP, Collection<SP, T>>>
where
    SP: SessionParameters,
    C: Class + Collected,
    T: Erasable,
{
    let arg = values.node.node.clone();
    let name = format!("collected|{}", arg.node().name);
    collect_impl(name, arg, group)
}

/// Same as [`collect`], but with a disambiguator added to the slot name.
///
/// Use instead of [`collect`] when the same mapping needs to be collected more than once
/// (e.g. with different groups).
pub fn collect_into<SP, C, T>(
    disambiguator: &str,
    values: &Node<C, Mapping<SP, T>>,
    group: &impl PartyGroup<SP::Verifier>,
) -> Node<C::Output, Scalar<SP, Collection<SP, T>>>
where
    SP: SessionParameters,
    C: Class + Collected,
    T: Erasable,
{
    let arg = values.node.node.clone();
    let name = format!("collected|{}({disambiguator})", arg.node().name);
    collect_impl(name, arg, group)
}

fn collect_impl<SP, C, T>(
    name: String,
    arg: NodeRef<SP>,
    group: &impl PartyGroup<SP::Verifier>,
) -> Node<C, Scalar<SP, T>>
where
    SP: SessionParameters,
    C: Class,
{
    Node::new(Scalar::new(
        name,
        NodeKind::Collect {
            arg,
            group: group.clone_box(),
        },
    ))
}
