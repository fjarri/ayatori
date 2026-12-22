# Internal checks and expansions

This chapter describes what is hidden from the protocol writer in the [previous chapter](./formalism.md): how the user-facing nodes are expanded into internal ones, how storage slots are named, and how messages are signed, checked and stored.

Notation: an internal node is written as

```ignore
slot-name: class[type] = function(args...)
```

where `slot-name` is the name of the storage slot the node's result goes to (see [Storage slots](#storage-slots)), and `class[type]` is its class as defined in the previous chapter.


## Session ID

Each protocol execution (session) gets a session ID, which must be unique at least within the set of sessions the user wants to distinguish, and identical for all the parties taking part in the session.
It is created by the user and passed to the protocol executor, either:

- randomly (`SessionId::random`, available only with the `dev` feature, since one party choosing a random ID for everyone defeats the purpose of a distributed protocol), or
- deterministically, from a hash of some external data (`SessionId::from_seed`), e.g. a block hash combined with the shared inputs and the identities of the parties.
  The seed must not be reused, and should not be predictable in advance.

The session ID is included in the metadata of every signed value (see [Sending messages](#sending-messages)).
This is what prevents replay attacks: a value signed in one session is rejected by any other session.
It also scopes the evidence: evidence of malicious behavior is only valid for a given session ID, so a collision of session IDs would let a value from one session be used as evidence in the other.


## Storage slots

During the protocol execution, every node has a storage slot associated with it, where its result goes.
A scalar node's slot holds one value; a mapping node's slot holds a map `id -> value` that is filled entry by entry.
A slot is written exactly once (or once per `id` for mappings); a second write is a runtime error.

In mathematical notation we could write something like `all_x = collect(x, all_parties)`, and have it automatically follow that the storage slot for this node is named `all_x`.
Unfortunately, it is not convenient to do so in Rust, since the name of the target variable would have to be repeated, something like `all_x = collect("all_x", x, all_parties);`.
Also, providing an explicit name for every node would make the code very noisy.

`ayatori` attempts to balance several requirements:

- minimize the number of times an explicit slot name has to be provided;
- keep the slot names human-readable and traceable back to the nodes for debugging purposes (if that was not a requirement, we could just use UUIDs);
- make name clashes impossible, as long as all the names (labels) explicitly provided by the user when writing the protocol are distinct.

This is done via storage name tags, assisted by type restrictions in the Rust API (like making it impossible to use a message channel more than once) that minimize the number of names the user has to keep distinct.

### Explicit names

An explicit name needs to be provided for:

- nodes executing user-supplied `SF`, `MF` and `Fork` functions (a fork takes three names: one for the function itself, and one for each of its outputs);
- protocol inputs (`shared_input`, `private_input`);
- message channels (the message label, which is used both for the storage slots and in the message metadata);
- `collect` nodes, but only if the same mapping is collected more than once (`collect_into(disambiguator, ...)`);
- nested protocols (`with_prefix(prefix, ...)`, see [Nested protocols](#nested-protocols)).

Everything else is derived automatically from these names.

### Tags

A slot name is a **tag** applied to a **full name**.
The full name is a user-provided name together with the list of prefixes added by nested protocol calls; it is displayed as `prefix1/prefix2/name`.
The tag records which kind of node produced the value, so the same user-provided name can be used by several internal nodes without a clash.
Tags are added internally, but it is useful to be aware of the rules governing them since they are shown in debug output, errors, evidence description, and so on.

The tags are (as displayed in debug output and errors):

| Tag                                   | Type | Produced by                                                                    |
|---------------------------------------|------|--------------------------------------------------------------------------------|
| `name` (no decoration)                | `S`  | user `SF` and `Fork` nodes, `constant`, `scalar_alias`                         |
| `name` (no decoration)                | `M`  | user `MF` nodes, `mapping_alias`                                               |
| `arg|name`                            | `S`  | protocol arguments (only scalar arguments are supported for now)               |
| `merged|a-or-b`                       | `S`  | `merge(a, b)`; the name is built from the slot names of both arguments         |
| `collected|slot`, `collected|slot(d)` | `S`  | `collect` of the mapping with slot `slot` (with an optional disambiguator `d`) |
| `signed-shared-local|label`           | `S`  | `serialize-and-sign-scalar` (outgoing shared message)                          |
| `signed-personal-local|label`         | `M`  | `serialize-and-sign-mapping` (outgoing personal messages)                      |
| `sent-shared|label`                   | `D`  | `send-signed-shared`                                                           |
| `sent-personal|label`                 | `M`  | `send-signed-personal`                                                         |
| `sent-all|label`                      | `D`  | `send_all`: all personal messages labeled `label` were sent                    |
| `signed-remote|label`                 | `M`  | `receive-verified` (incoming signed values)                                    |
| `received|label`                      | `M`  | `deserialize-and-check`                                                        |

<!--
TODO: the code still uses the old tags `signed-bc-local`, `signed-dm-local`, `sent-bc` and `sent-dm` (and `is_direct`, see below); rename them to match.
-->

<!--
TODO: change tag display to use `|` instead of parentheses
-->

Even though user-computed values are displayed without decoration, they are still tagged internally (as `ComputedScalar`/`ComputedMapping`), so a user node named `sent-shared|x` cannot clash with the actual `sent-shared|x` slot.

Most tags simply wrap a full name and do not stack: e.g. `received|label` is derived from `signed-remote|label` by replacing the tag.
`collected` has a special status: it is added on top of the complete slot name of its argument, e.g. `collected|received|label` or `collected|signed-remote|label`.
This is what makes collecting different nodes derived from the same label safe without explicit disambiguation.
(`merged` also derives its name from the full slot names of both arguments, but as a plain string, so it is a new full name rather than a stacked tag.)

<!--
TODO: - use a custom struct for the merged tag, so that we don't have to rely on "a-or-b" not being taken
-->

### What prevents clashes

The guarantee is: **if all the explicit names listed above are distinct within a protocol, all slot names are distinct.**

- Slots derived from the same name differ by their tags.
- A message channel half can only be used once (enforced by the type system), so a label produces at most one set of send slots and one set of receive slots.
- `collected` contains the full slot name of its argument, so different mappings collected into scalars never clash; collecting the same mapping twice requires a disambiguator.
- Nested protocols are separated by their prefixes, so the requirement only applies within a single `with_prefix` call (or the top level of `Protocol::build`).

The requirement itself is checked when the graph is turned into rules: if two different nodes end up with the same slot, or two outgoing (or two incoming) messages have the same label, building the session fails.
The only exception is private input leaves (including the RNG): several nodes standing for the same input share its slot.
Public inputs carry their values, given when the graph is built, so two shared inputs with the same name are rejected.

### Nested protocols

A nested protocol is just a function building a part of the graph from the nodes passed to it.
`with_prefix(prefix, || ...)` calls it and adds `prefix` to the full name of every node created during the call (including message labels, so `label` becomes `prefix/label` in the metadata of the messages it sends and expects); the nodes created before the call, such as the arguments, are not affected.
So two calls of the same function with different prefixes never clash, and neither do their messages.
The private inputs created inside get prefixed too, so the protocol has to provide them under the full name (`prefix/name`).


## Randomness

In the [previous chapter](./formalism.md) the RNG is part of `private-data`: an `Opq[S]` leaf that functions take as an ordinary scalar argument, such as `sf_rng(private-data)`.
This silently assumes that every function using it (including every call of a mapping function with different IDs) gets randomness of its own, as if the RNG were seeded anew on every use.
An ordinary scalar node does not behave like that: it has one value, stored in its slot once and passed by reference to every function that uses it.
Several functions sharing one RNG state would need mutable access to it, which would force them to run one after another and make the results depend on the order in which they run.

So in code the RNG is a separate node type, `Rng`, created with `secret_rng()`.
For the purposes of provability propagation it is a regular `Opq[S]` leaf (it has the class `Opq`, opaque), and it can be used as an argument of any function that accepts `Opq` (or weaker) arguments.
What differs is its value:

- the RNG node's slot holds an **RNG source**, a random seed created from the RNG the user passes to `Session::new`;
- whenever a function that takes the RNG as an argument is called, a fresh RNG is derived from the source for that particular call, and passed to the function by value (`SP::Rng`, not `&SP::Rng`).

That is, the RNG is a scalar node that does not have the same value on every use; its value is generated anew on every function call.

The RNG for a call is derived deterministically from the source and the identity of the call: the slot name of the node being computed (and, for a mapping function, the ID of the entry being computed).
The seed of the new RNG (`SP::Rng: SeedableRng`) is the hash (with `SP::Digest`) of the source seed and the identity of the call.
This gives every call an independent stream regardless of how the calls are scheduled, and makes a whole session reproducible from a single seed in development settings.
The randomness used for signing messages is derived the same way (with the slot of the signed value as the identity), so the session does not need an RNG after it is created, and every computation can be executed on any thread without access to shared state.
Since nothing built on an `Opq` node can lead to a provable failure, evidence verification never needs to recompute a value derived from the RNG, so this reproducibility is only a convenience for development, not a security requirement.

Because of the different value semantics, the RNG node is restricted compared to other scalar nodes:

- it cannot be used as a dependency (it is a leaf that is available from the start, so a dependency on it would be meaningless);
- it cannot be sent: its stored value is the RNG source, from which all of this party's randomness in the session is derived, so it must never leave the party.
  To send random data, it has to be generated in a function taking the RNG as an argument, and the resulting scalar sent instead.


## Sending messages

`send(*label, s, parties)` (a shared message) expands into two nodes internally:

```ignore
signed-shared-local|label = serialize-and-sign-scalar(private-data, label, parties, s)
sent-shared|label         = send-signed-shared(signed-shared-local|label, parties)
```

`send(@label, m, parties)` (personal messages) expands into three:

```ignore
signed-personal-local|label = serialize-and-sign-mapping(private-data, label, m)
sent-personal|label         = send-signed-personal(signed-personal-local|label)
sent-all|label              = send_all(sent-personal|label, parties)
```

In the Rust API the last node is created by a separate call (`send_all`), which is where the destination set `parties` is given; that set then propagates upwards and determines which entries of `m` are signed and sent.

<!--
TODO: exposing `sent-personal|label` seems to be a remainder from earlier days when message sends could fail; now it seems there's no point in exposing anything but `sent-all|label`
-->

Classes:

- Serializing and signing cannot fail, so `serialize-and-sign-scalar` and `serialize-and-sign-mapping` are `SF-Inf` and `MF-Inf` correspondingly, with normal provability propagation.
- `sent-shared|label` and `sent-all|label` are `D` nodes and follow the formalism's rule: their class is `fail(Weakest)`.
  `send_all` turns the internal `sent-personal|label` mapping directly into a `D` node; it waits for all of `parties` like a `collect`, but since a `D` node has no value, the `collect` rule (`Prov` becomes `Opq`) does not apply.
- `sent-personal|label` is an internal mapping with `()` values, of class `fail(Weakest)` as well.

`serialize-and-sign-scalar` and `serialize-and-sign-mapping` serialize the given value (the scalar, or the entry of the mapping for the given destination), attach the metadata to it, and sign the whole package.
The metadata consists of:

- the session ID;
- the full message label (with any nested-protocol prefixes);
- the intended recipient(s): for a shared message, a hash of the (sorted) set `parties` of all its recipients; for a personal message, the ID of its single recipient.

The formalism only requires that the metadata identify the intended recipient(s); the two representations are chosen so that a shared message is signed once for all its recipients, while a personal message is bound to the one party it was sent to.
Including the recipient set of a shared message is not strictly needed to prevent impersonation (all the recipients get the same value, and every label belongs to a single send node with a party set fixed at build time), but it makes the metadata say the same thing for both kinds, and lets a recipient check that the message was meant for the recipients it expects.

<!--
TODO: the code currently records the recipients as `Option<destination>`: `None` for a shared message, `Some(id)` for a personal one. Switch shared messages to the recipient-set hash.
-->

The signature is computed over a domain-separated hash of the serialized metadata and the serialized payload.
The resulting **signed value** carries the signature, the signer's verifying key (the party ID), the metadata, and the serialized payload.

Signed values can be bundled together into one **message** if they share a destination and a session ID.
Whether that happens is up to the transport: a send task can be turned either into one message per signed value (a shared message to its set of recipients and personal messages separately) or into one bundled message per destination.

<!-- TODO (#10): this is subject to change, depending on how the issue is resolved -->


## Receiving messages

A message coming from a party is a list of signed values (produced as described in the previous section).
On reception, the user associates a **message ID** with it (e.g. `MessageId::random`) and passes it to `ayatori` along with the message.
If there is anything wrong with a value that is not a provable failure (e.g. a wrong session ID, or a signature mismatch), that message ID will be reported back to the user, who may or may not be able to act on it, depending on the transport layer (for example, if the transport authenticates the connection, the sending party can be blamed for a bad message).

<!-- TODO: we need to expose a function that would allow the user to implement an external proof of such a failure: that is, the user should be able to create a "verification-only" session (using only shared data) and pass it the offending message, getting the same error in response. -->

The process goes as follows.

**1. Preprocessing.**
The received message is split into signed values, and each signed value passes through a **preprocessing function** that checks (and reports the message ID to the user on failure):

- the signer is one of the session's participants (otherwise even a provable failure would be useless, since the signer is not part of the session);
- for a personal message, the recipient is this party (a value addressed to someone else may be a replay of a legitimate value); the recipients of a shared message are checked later, in step 3, where the expected recipient set is known from the graph;
- the session ID is correct (a value from another session may be a replay as well);
- the signature is correct.

None of these failures are provable: in each case the value could have been produced legitimately (in another session, for another party), or not produced by the claimed signer at all.

These checks are independent for each value and can be done in parallel.

**2. Storing.**
The verified values have to be saved to the storage, so from here on things are necessarily sequential.
A verified value from party `id` labeled `label` goes into the entry `signed-remote|label[id]`; note that the slot name comes from the (signed) metadata, not from the graph.
Before saving, we check whether that entry is already occupied:

- if the stored value has the same metadata and the same payload, this is a duplicate; it is dropped, and both message IDs are reported to the user (resending is not provable misbehavior: anyone could have replayed the message);
- if the metadata or the payload differ, this is a provable failure: two values signed by `id` for the same label in the same session.
  The evidence is the two signed values.

Otherwise the verified value is saved, along with the message ID (to be reported if a duplicate arrives later).

**3. Entering the graph.**
This is how a received value enters the protocol graph: as an entry of the `receive-verified|label` leaf node, which is a `Prov[M]` mapping of verified signed values.
It is followed by an internal `MF-A` node `deserialize-and-check`, which checks:

- that the recipient metadata matches the kind of the label: a single recipient for a personal label, and, for a shared label, the hash of the recipient set expected for that label (the signer may have signed a value of the wrong kind, or for the wrong recipients; unlike the checks in preprocessing, this is the signer's fault and is provable);
- that the signer is one of the senders expected for this label (determined by the downstream sinks, see the previous chapter);
- that the payload deserializes into the expected type.

<!-- TODO: do we need to check that the label is one of the expected ones (one of the channel labels)? -->

If one of the checks fails, the failure is blamed on the signer, and, like for any other `MF-A` function, the evidence is built by tracing the arguments back to the `signed-remote|label` leaves and taking the signed values stored there.

From the user's point of view, `receive(*label)` or `receive(@label)` get expanded into:

```ignore
signed-remote|label: Prov[M] = receive-verified(label)
received|label:      Prov[M] = deserialize-and-check(signed-remote|label, kind)
```

where `kind` is the kind of the label (shared or personal), fixed at build time, declaring what is expected in the recipient metadata.


### Evidence verification

A third party verifying the evidence of a provable failure needs only the session ID and the shared data:

- for conflicting values: both signatures are correct, both values are signed by the accused party, have the same label and the same session ID, and different payloads;
- for a failure of an `MF-A` function (including `deserialize-and-check`): the signed values are correct, signed by the accused party, and belong to the session; then the verifier builds the graph for the party that reported the failure, takes the part of it the failed node is computed from (its arguments, recursively, ignoring dependencies, which only affect *when* something is computed), runs it on the signed values and the shared inputs, and checks that the failed node fails for the accused party.


## Forwarding

A `Fwd` node is essentially the `signed-remote|label` node, i.e. the received values *before* they were stripped of signatures and metadata, so they can be sent on and verified by someone else.

`receive-forwardable(original)` expands to

```ignore
signed-remote|original: Prov[M] = receive-verified(original)
received|original:      Prov[M] = deserialize-and-check(signed-remote|original, kind(original))
```

with the node wrapped in a marker type (to assert that it can only be used in `unpack-forwardable` or `send-forwarded`).
The deserialization is always performed, even if the values are not used directly, since `send-forwarded` uses it as a precondition.

`unpack-forwardable(fwd)` simply gives access to `received|original`.

`send-forwarded(*forwarded, fwd, senders, destinations)` waits until the values from all of `senders` are deserialized and checked,
and then collects their *signed* versions and sends the collection as a shared message:

```ignore
collected|signed-remote|original: Opq[S]     = collect(signed-remote|original, senders)  // waits on received|original
sent-shared|forwarded:            Prov[D] = send(*forwarded, collected|signed-remote|original, destinations)
```

(the second line expands further, as described in [Sending messages](#sending-messages)).
Waiting on the deserialized values ensures that an honest forwarder never forwards a malformed value: otherwise it would be blamed for it by `check-forwarded` below.
Since `collect` keeps the full slot name of its argument, collecting `unpack-forwardable(fwd)` elsewhere produces `collected|received|original`, which does not clash with the slot above.

`receive-forwarded(*forwarded, original, senders, forwarders)` expands to:

```ignore
received|forwarded:           Prov[M]  = receive(*forwarded)
verified-forward|forwarded:   Prov[M]  = check-forwarded(received|forwarded, original, senders)  // MF-A
collected|verified-forward|forwarded: Opq[S] = collect(verified-forward|forwarded, forwarders)
transposed-forward|forwarded: Prov[M]  = transpose-forwarded(collected|verified-forward|forwarded)  // see below
received-forward|forwarded:   Prov[M]  = deserialize-and-check-forwarded(transposed-forward|forwarded)  // MF-A
```

- `check-forwarded`, for the forwarder `b`, runs the same checks as the preprocessing function on each forwarded value, but this time a failure is provably attributable to `b`, since `b` signed the bundle.
  In addition it checks that the label of every value is `original`, that the set of signers is exactly `senders` (one value each), and that the recipient metadata matches the kind of `original`: for a personal label, the recipient of every value is `b`; for a shared label, it is the hash of the recipient set expected for `original` (which must include `b`).
- `transpose-forwarded` converts the map `forwarder -> sender -> value` into `sender -> forwarder -> value`.
  This is neither an `SF` nor an `MF` in the sense of the formalism (it turns a scalar into a mapping), and its class does not follow from the generic rules: by them it would be `Opq`.
  It is `Prov` because every entry `[c]` consists only of values signed by `c`, so it can be included in evidence against `c` as is.
  That is, when `ayatori` collects evidence for a failure, `transposed-forward` is treated as a leaf, just like `signed-remote`.
- `deserialize-and-check-forwarded` is an `MF-A` function similar to `deserialize-and-check` (with the kind of `original`), but working with a map `forwarder -> signed value` instead of a single signed value.
  The result `m[c][b]` is "what `c` sent to `b`, as reported by `b`".
  For a shared `original` it also checks that all the forwarded values from `c` are the same; if two of them differ, `c` has signed two different values with the same label, and the failure is blamed on `c` with the two signed values as evidence (the same evidence as for conflicting values in [Receiving messages](#receiving-messages)).

In the API, `receive-forwarded` is split in two: [`ForwardedMessageIn::receive`](protocol_author_api::ForwardedMessageIn::receive) creates the first two nodes, which are shared,
and [`ForwardedMessages::collect`](protocol_author_api::ForwardedMessages::collect) (or [`ForwardedMessages::collect_into`](protocol_author_api::ForwardedMessages::collect_into)) creates the last three,
so the same forwarded messages can be collected with several quorums.
The disambiguator is added to the names of the last three slots, e.g. `transposed-forward|forwarded, d`.

The evidence for a failure of `deserialize-and-check-forwarded` for `c`, or of any provable function that depends on it, includes `transposed-forward|forwarded[c]`: the values signed by `c`, keyed by the forwarders.
The verifier checks that they come from a quorum of `forwarders`, and that each of them is signed by `c`, has the label `original`, recipient metadata matching the kind of `original` (the forwarder as the recipient for a personal label, the expected recipient-set hash for a shared one), and the right session ID.
It does not need the forwarders' own messages (they are not to blame).

`first-of(d1, d2)` has no expansion of its own: it is a `D` slot that is filled (with an empty value) as soon as either of the two slots is filled.

<!-- TODO: `DuplicateMessagesError` is created with the stored value's message ID in both `first` and `second` (`session.rs`, `try_add_verified_value`), so the user never learns the ID of the new message. -->

<!-- TODO (#8): **Destination check and multiple local parties.** Preprocessing checks the destination against a set of "local participants", which currently only contains this party. If one session ever serves several parties, the `signed-remote|label[id]` slot must be keyed by destination as well, otherwise two legitimate personal messages from `id` to two local parties would be treated as conflicting. -->

<!-- TODO: **Conflicting values with different metadata.** The session treats two values with the same label but different metadata (in practice, a different destination) as conflicting and produces evidence, but evidence verification rejects evidence whose metadata differ. Either the session should only compare payloads when the metadata are equal (and treat a destination mismatch differently), or the verifier should accept differing destinations. -->
