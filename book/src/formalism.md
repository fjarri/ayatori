# User-facing representation

This chapter describes the protocol graph the way a *protocol writer* sees it.
Everything that `ayatori` can do automatically is hidden, and what remains is a small "grammar" of node types and functions that describes any protocol implementable in `ayatori`.

The chapter has two goals:

1. Give a minimal vocabulary for describing protocols, which maps one-to-one onto the Rust types the protocol writer works with.
2. Define precisely what it means for a protocol's errors to be *attributable* or *provable*, in a way that can be checked mechanically. The intention is to enforce these properties with the type system (see [Enforcing guarantees with types](#enforcing-guarantees-with-types)).

Throughout this chapter we stay in the "mathematical domain": functions are computed exactly as written, and the only reason they can fail is the data they receive.
In the actual implementation any function can also fail because of local problems (bugs, misconfiguration, resource exhaustion). These are *runtime errors*, and they are not considered here: when we call a function "infallible", we mean that no failure can be caused by other parties.

Another kind of error left out of this chapter are **spurious errors**: failures that happen by chance, with negligible probability, through no fault of any party.
For example, independently generated random contributions may add up to zero.
Following the usual convention in cryptographic definitions, all the guarantees below hold "except with negligible probability", so spurious errors do not affect the classes, and any function, infallible or not, may produce them.

At runtime a spurious error is handled like a runtime error: the decision is delegated to whoever is running the protocol; in the example above the protocol will probably be aborted and restarted.
But unlike a runtime error, declaring an error spurious is a *security claim* made by the function's author: no party or coalition of parties can make it happen with non-negligible probability.
That claim needs justification and can be wrong (see the example of unattributable failures [below](#kinds-of-failures)); a spurious error that actually happens in practice points to an attack or a bug.


## What is hidden from the user

A real protocol execution involves a lot of machinery that a protocol writer does not need to think about:

- **Signing and verifying messages.** Every outgoing message is signed by the sender, together with its metadata (see [Sending](#built-in-functions)), and every incoming message is checked against the sender's verifying key, along with other checks. In this chapter a received message is simply "a value from party `id`".
- **Serializing and deserializing.** Values are written as if they were sent over the wire as-is.
  In the library, a message that fails to deserialize will produce a provably attributable failure (since the payload is signed).
- **Protection from DoS or replay attacks.** This is also handled by the library itself.
- **Party identities.** Internally a party is identified by its verifying key; since signatures are hidden, here a party ID is just an opaque unique identifier.

What remains are two main kinds of nodes (scalars and mappings), along with some helper ones, a handful of built-in functions, and the user's own functions.


### Assumption: messages arrive and are authentic

All the guarantees in this chapter assume that every message a party expects does arrive, and is properly signed by its claimed sender.
This is a real limitation: any party can turn a provable protocol into a merely attributable one (or stall it) simply by not sending anything, or by sending garbage that cannot be authenticated.
Such cases cannot be attributed by the protocol itself, since an unauthenticated message cannot be tied to a party.

The exact way these cases are handled in `ayatori` and what is expected from the user will be described in the next chapter.


## A first example

Consider a simple distributed RNG protocol written in this chapter's notation.
`P` is the set of all participants, `:x` is a (shared) message label.

```ignore
my_x     = sf_rng(secret-data)                         // s: our random contribution
sent_x   = send(:x, my_x, P)                           // sent: "we have sent it"
x        = receive(:x)                                 // m: id -> the value received from id
x_valid  = mf_check_range(public-data, x)              // m: id -> x[id], if it is in range
xs       = collect(x_valid, P)                         // s: { id -> x_valid[id] for id in P }
result   = sf_sum(public-data, xs) when sent_x         // s: the output
```

Things to note:

- `secret-data` provides our RNG, `public-data` provides the modulus. Both are leaves of the graph.
- `x` and `x_valid` are *mappings*: they hold one value per party. `mf_check_range` is called separately for each party, as soon as that party's message arrives.
- The set of parties for which `x` and `x_valid` are computed is not stated where they are defined.
  It is determined by the `collect` node downstream that asks for all of `P`.
- `collect` turns the mapping into a single scalar once every party in `P` is present.
- `when sent_x` is a *dependency*: `result` does not use the value of `sent_x`, but is not computed until `sent_x` is available (that is, until our own contribution has been sent out).
- If `mf_check_range` fails for some `id`, the failure is caused by the message party `id` sent, so it can be blamed on `id`.
  Moreover, since the message is signed and the check only depends on public data, anyone can re-run the check on that message and confirm the blame.
  We will say that the graph of `x_valid` and nodes leading to it is **provable** (`prov[m]`), and the rest of the chapter makes this precise. (In fact, the whole graph of `result` is provable as well)


## Node types

Each node of the graph has a **type**, and (except for the leaves) a function that computes the node's value from the values of other nodes or some other operation (like sending or receiving messages).
The protocol graph is a DAG with a single output node.

There are the following node types:

- **`s` (scalar)**: a single value. The value is opaque to `ayatori`: it can be a number,
  a struct, or even a collection, but the framework never looks inside.
- **`m` (mapping)**: a map `id -> value`, where `id` is a party ID. A mapping is filled *entry by entry*: different entries may become available at different times (for example, as messages from different parties arrive), and computations that depend on a mapping are performed per entry, without waiting for the whole mapping to fill up.
- **`fwd` (forwardable)**: a collection of received messages that has been packaged so that it can be forwarded to other parties, with the original senders' signatures intact.
  Like a mapping, it is filled entry by entry (one entry per original sender), and its entries can be accessed one by one via `unpack-forwardable`.
  It is a separate type only so that it can be passed to `send-forwarded`, which ordinary mappings cannot.
  See [Forwarding](#forwarding) for why it exists.
- **`sent`**: a label returned by various `send-*` functions, signifying that the messages were passed to the user for sending out.
  Can be only used as a dependency.


Note the distinction between a mapping node and a scalar node whose value happens to be a map (such as `xs` in the example above). The former is a *graph-level* property that `ayatori` uses to schedule computations per party; the latter is opaque, and only the user's functions know it contains a map.

### Build-time parameters

Some arguments of the built-in functions are not nodes but constants fixed when the graph is
built.
The notation below refers to the type of such variables, not to the variables themselves --- there may be several available of the same type.

- **`P`**: a set of party IDs.
- **`Q`**: a set of party IDs with an associated quorum rule (e.g. a threshold rule "any `k` of these `n`").
  Naturally, every value of type `P` is also of type `Q` (with a trivial quorum of all parties).
- **`L`**: the label of a message, used to match outgoing messages on one party with
  incoming ones on another. A label has one of two **kinds**, and the kind is part of the label itself, marked by its prefix:
  - **shared** (`:x`): the message is a single value, the same for all its recipients;
  - **personal** (`@x`, as in "@ someone" in a chat): every recipient gets a value of its own, intended for it alone.

  The kind is part of the label's identity: wherever the label is used, it carries its kind with it, and the same name cannot be used with both prefixes. Below, `:L` and `@L` stand for a label of the corresponding kind, and a plain `L` for a label of either kind.

**Labels are unique.** Each label belongs to exactly one send node of the protocol, and every party set is fixed when the graph is built (it is a build-time parameter, never derived from data).
So a label alone determines who sends the message, what kind of message it is, and who its recipients are.
On the receiving side, a label is received by at most one node (`receive` or `receive-forwardable`).

### Leaves

The leaves of the graph are of two kinds (apart from `receive-*` nodes, which are also leaves, but take their values from the network):

- **`public-data`**: the public inputs of the protocol, known to and identical for all parties (e.g. the set of participants, the curve parameters, a public key being re-shared).
  These are also assumed to be available at a later time if one needs to verify an evidence of malicious behavior generated while running the protocol.
- **`secret-data`**: inputs that are known only to this party, such as its key share
  or its random number generator.


## Functions

### User-defined functions

There are two shapes of user-defined functions:

- `sf(s...) -> s` (**scalar function**): takes any number of scalars and returns a scalar.
  It runs once, when all of its arguments are available.
- `mf(s..., m...) -> m` (**mapping function**): takes scalars and mappings and returns a mapping.
  It is applied *lazily, per ID*: for a given `id`, it runs as soon as all scalar arguments and the `id` entries of all mapping arguments are available, and produces the `id` entry of the result.
  The function also receives `id` itself.

  Which IDs a mapping function is applied to is not specified at the function itself.
  It is determined by the **sinks** downstream of it: `collect`, `send` and `send-forwarded` nodes, which are the only nodes that name an explicit party set. The set of IDs required by the sinks is propagated upwards through all mapping nodes leading to them.
- `fork(s...) -> (s, s)` (**fork**): takes scalars and produces one of two scalar nodes, written `left | right = fork(...)`.
  The user-defined part returns either `Left(value)` or `Right(value)`, and only the corresponding node is created, never both.
  Only the nodes that depend on created values are ever computed, so a fork lets the protocol take one of two paths depending on the data. It is paired with the built-in `merge` below.
  (If something should happen on both paths, it can be written as an ordinary node next to the fork.)
  Like any other node, a fork can have [dependencies](#dependencies), which delay the call of its function (and therefore both outputs).

<!-- TODO: add a description of `mf-a` functions with secret reveal. They act the same as regular `mf-a`, just need an associated function to be used during evidence checking. -->

### Built-in functions

**Collecting.**

- `collect(m, Q) -> s`: waits until the IDs present in the mapping form a quorum of `Q`, then returns a scalar containing the map of the collected entries.
  This is the only way to go from per-party values to a value that combines several parties.

**Sending.** Sending is unconditional: the result is available once the message is handed over to the transport, and delivery is not confirmed. The result is a `sent` node: it carries no value and can only be used as a dependency, e.g. "do not output until our message is sent".

- `send(:L, s, P) -> sent`: sends a **shared** message: the same scalar value, labeled `:L`, to every party in `P`.
- `send(@L, m, P) -> sent`: sends a **personal** message to each party: party `id` in `P` gets the entry `m[id]`, labeled `@L`. Typical use: sending each party its own secret share.

The kind of the label must agree with the type of the value: a shared label is sent with a scalar, a personal one with a mapping.
(Sending the same value to everyone as personal messages is never needed in practice; if it is, the scalar can first be turned into a mapping with an `mf`.)

The metadata of every message, signed together with its value, includes its label and its **intended recipient(s)**.
For a personal message this is what prevents a recipient from passing the value it was sent off as one that the sender addressed to some third party.
How exactly the recipients are recorded is described in the next chapter.

**Receiving.** A receive node is a leaf whose entries come from the network.
Like a mapping function, it does not name the senders it expects; that is inferred from the sinks downstream.

- `receive(:L) -> m`: `m[id]` is the shared message labeled `:L` sent by `id` (to us and the other recipients).
- `receive(@L) -> m`: `m[id]` is the personal message labeled `@L` that `id` sent to us.

In both cases the result is a mapping, one entry per sender; the kind of the label only says how the message was sent, and what to expect in its metadata.

**Merging.**

- `merge(s, s) -> s`: joins the two paths of a fork back together.
  It is triggered as soon as one of its arguments is available, and returns an `Either` value: `Left` or `Right`, depending on which argument it was.
- `merge(sent, sent) -> sent`: the same for `sent` nodes; the result is available as soon as the send on either path has happened (there is no value, so no `Either`).
  Mixing a scalar and a `sent` node in one `merge` is not allowed.

  The two arguments of a `merge` must be **mutually exclusive**: there must be a fork `F` such that one argument *requires* `F`'s left output and the other requires `F`'s right output.
  Since a fork creates only one of its outputs, at most one of the arguments can ever be computed, so there is nothing to wait for, and the result is determined by the data alone.
  This condition is checked when the graph is built. (Forks can be nested, and the condition only requires *some* fork to separate the two arguments.)

  A node *requires* a fork output if it cannot be computed unless that output is created:

  - a fork output requires itself, and everything its fork requires;
  - a `merge` requires only what *both* of its arguments require, since it is computed when either of them is;
  - any other node requires everything that any of its arguments and dependencies require, since it needs all of them.

  Note that merely depending on a fork output (directly or transitively) is not enough: a dependency path may go through a `merge`.
  For example, in
  ```ignore
  l | r = fork(...)
  m     = merge(l, r)
  a     = sf(m)
  b     = sf(r)
  ```
  `a` depends on `l` and `b` depends on `r`, but when the fork takes the right path both `a` and `b` are computed, so `merge(a, b)` is not allowed.
  By the rules above, `a` requires nothing (`m` requires only what both `l` and `r` require), so it is rejected.

- `first-of(d, d) -> sent`: available as soon as either of its two arguments (scalars or `sent` nodes) is available.
  Unlike `merge`, the arguments do not have to be mutually exclusive: both may be computed, and which one came first depends on the order of events.
  This is fine because the result carries no value and can only be used as a dependency, which affects *when* something is computed, but not *what*.
  A typical use is a trigger that can be reached in two ways, e.g. "send `ready` when our own check has passed, or when enough other parties have sent their `ready`".
  For the purposes of mutual exclusivity, `first-of` requires what both of its arguments require, like `merge`.

The main use of fork and merge is the graph analogue of *error rounds*.
Some failures cannot be attributed immediately: for example, a combined value turns out to be
invalid, and any of the parties could be responsible. In that case the parties can exchange proofs
of their own correct behavior, and the party that sent an incorrect proof is the one at fault.
Since this costs extra work, it should only happen when the failure is actually detected.
Continuing the first example (`x` are the received contributions, `xs` their collection):

```ignore
ok | bad = fork_check(xs)                          // Left if xs is valid, Right otherwise
proof    = sf_prove(secret-data) when bad
sent_proof = send(:proof, proof, all_parties)
proofs   = receive(:proof)
verified = mf_verify(public-data, x, proofs) when bad  // fails for id if id's proof of x[id] is invalid
all_ok   = collect(verified, all_parties)
resolved = sf_resolve(all_ok) when sent_proof        // all proofs are valid: a spurious error
result   = merge(ok, resolved)
```

### Dependencies

Sometimes a node needs to wait for another node without using its value.
The typical case is "send `y` only after we received `x` from all parties" (for example, revealing a value only after everyone has committed to theirs).
Any node can have, in addition to its arguments, a list of **dependencies**:

```ignore
sent_y = send(:y, y, all_parties) when xs_collected
```

The node is computed only when all of its arguments and all of its dependencies are available, but the values of the dependencies are not passed to its function.
Only scalar and `sent` nodes can serve as dependencies.

### Forwarding

Sometimes a party needs to show other parties the messages it received.
A typical case is any protocol that says "echo this message to other parties".
A more sophisticated case is when a protocol wants to use a collected value in a function whose failure is supposed to be provably attributable (to a single party).
To do this we need every party to forward the values they received from other nodes to us.
Then in case of a failure, for any ID we would have a full set of signed messages from that ID containing all collected values, and thus we could use them in the proof.

An ordinary received value is just a value stripped of its signature and metadata: the user cannot prove to anyone else where it came from.
So forwarding goes through a separate type, `fwd`, which keeps whatever is needed to convince
the recipient that the messages are authentic (in practice, the original signatures and metadata;
this is described in the next chapter):

- `receive-forwardable(L_original) -> fwd`: receives the messages labeled `L_original` (shared or personal) and packages them
  (with signatures) for forwarding.
- `unpack-forwardable(fwd) -> m`: gives access to the received values, if we also want to use them
  ourselves. The result is the same as what `receive(L_original)` would have returned.
- `send-forwarded(:L_forwarded, fwd, P_senders, P_destinations) -> sent`: sends the packaged messages from `P_senders` to every party in `P_destinations`.
  The forward is the same for all destinations, so its label is always shared.
  Note that `P_senders` is not a set with a quorum; the forwards will not be sent until messages from all `P_senders` are received.
  Only the messages that passed the checks of `unpack-forwardable` (that is, successfully deserialized) are forwarded,
  so that an honest forwarder cannot be blamed for a malformed message it received.
- `receive-forwarded(:L_forwarded, L_original, P_senders, Q_forwarders) -> m`: receives messages labeled `:L_forwarded` that were forwarded to us, and waits until they arrive from a quorum of `Q_forwarders`. The result is keyed by the *original sender*; each value is itself a map keyed by the *forwarder* (a recipient of the original message that forwarded it to us). So `m[c][b]` is "what `c` sent to `b`, as reported by `b`".
  `P_senders` and `Q_forwarders` say which original senders and which forwarding parties we expect.
  The same forwarded messages can be received several times with different `Q_forwarders` (e.g. to act on a smaller quorum first, and on a larger one later).

Each forwarded message is checked as if we had received it from its original sender ourselves, except that it was intended for the forwarder rather than for us.
What else is checked depends on the kind of `L_original`:

- **Personal** `L_original`: the forwarded message must have been addressed to the forwarder.
  Values sent by `c` to different forwarders may legitimately differ, so `m[c][b]` is generally different for different `b`.
- **Shared** `L_original`: the message has no single addressee, and any of its recipients can forward it.
  An honest `c` sends only one value labeled `L_original`, so `m[c][b]` must be the same for every forwarder `b`.
  If two forwarders report different values from `c`, `c` has signed two different values with the same label, which is a provable failure of `c` (the evidence is the two signed values).

Since every value in `m[c]` is signed by `c`, a failure of an `mf-a` function of `m` for `c` is provable, even though `m[c]` combines values received from different parties.
For example, here is the core of a Bracha-style reliable broadcast of a value from `s`, sent in shards, one to each party, with `f` faulty parties out of `n`:

```ignore
sent_value  = send(@value, shards, all_parties)                  // only for s
value       = receive-forwardable(@value)
sent_echo   = send-forwarded(:echo, value, {s}, all_parties)
echoes      = receive-forwarded(:echo, @value, {s}, (n - f) of all_parties)
checked     = mf_check(echoes)   // fails for s if the shards it sent to different parties are inconsistent
```

Here `@value` is personal, since every party gets its own shard.
Forwarding shared messages is needed, for example, in a DKG where each party sends a shared message with its part of a "label", whose combination is used as a tag for a ZK proof.
If checking a proof fails later, the verifier needs to reassemble the label, and since the parts are shared, the messages forwarded by any one party are enough:

```ignore
sent_part = send(:part, my_part, all_parties)        // our part of the label
part_fwd  = receive-forwardable(:part)               // fwd: everyone's parts, with signatures
part      = unpack-forwardable(part_fwd)             // m: id -> the part sent by id
parts     = collect(part, all_parties)               // s: all the parts, combined into the label
...
ok | bad  = fork_check(...)                          // Right if a proof check failed
sent_fwd  = send-forwarded(:part_fwd, part_fwd, all_parties, all_parties) when bad
fwd_parts = receive-forwarded(:part_fwd, :part, all_parties, 1 of all_parties)
                                                     // m: c -> b -> the part sent by c, as reported by b
```

<!--
TODO: broadcast. Here "broadcast" means sending a value so that it can be seen beyond its recipients
(by all the parties, or even by actors outside the protocol): the recipients use it, and everyone else ignores it.
It would be an option of shared sends (a performance and security detail of send semantics),
and would not affect receive nodes. Deferred for now; the term "broadcast" is reserved for this
and is not to be used for shared messages.
-->

## Errors

### Kinds of failures

A function may fail. What matters for the formalism is *who can be blamed* for a failure, and
*whether the blame can be checked by someone else*:

- **Infallible**: the function cannot fail because of anything other parties do (runtime errors aside, as explained at the beginning of the chapter).
- **Unattributable**: some party can cause the function to fail, but the failure cannot be blamed on a specific party.
  Example: parties send random contributions without committing to them first, and the protocol fails if the contributions sum to zero. A malicious party can wait until it has seen everyone else's contribution and then choose its own so that the sum is zero.
  Since every contribution looks equally random, nobody can tell which party did it.
  If the contributions are committed to before being revealed, nobody can force the sum, and the same failure becomes a spurious error (see the beginning of the chapter) instead.
- **Attributable**: every failure can be blamed on a specific party.
  The party detecting the failure is convinced, but may not be able to convince anyone else.
  Example: a party sends us a decryption key that does not decrypt the ciphertext *it sent only to us*: we know it is at fault, but a third party only has our word for what the ciphertext was.
- **Provable**: the failure is attributable, and the party detecting it can also produce **evidence**: a self-contained piece of data that anyone, given only the evidence and the `public-data`, can check to confirm that the blamed party is at fault.
  In practice the evidence consists of the blamed party's signed messages, and verification consists of re-running the part of the graph that led to the failure and checking that it fails again.

### User-defined functions by failure kind

Each user-defined function declares which kind of failures it may produce:

- `sf-inf`: infallible scalar function.
- `sf-u`: scalar function with possible unattributable failures.
- `sf-a`: scalar function whose failures are attributable to a specific party
  (the function says which).
- `mf-inf`: infallible mapping function.
- `mf-u`: mapping function with possible unattributable failures.
- `mf-a`: mapping function whose failures are attributable to the party whose entry
  is being processed (when computing entry `id`, the blame falls on `id`).

There is no separate "provable" kind of function: whether an attributable failure is also provable depends not on the function, but on *where its inputs came from*. This is what the graph classes below track.

### Protocol graphs by failure kind

A node, together with the subgraph that computes it, is assigned a **class**.
We write the class with the node type in brackets, e.g. `prov[m]` is "a mapping node of class `prov`".

Two properties of a node determine its class:

- **What failures can occur in its subgraph**: none, only provable ones, only attributable ones, or possibly unattributable ones.
- **Whether its value is reproducible.** Here *reproducible* has a specific meaning: a third party can recompute the value using only the public data and the messages of **a single party**.
  This is what a verifier needs in order to re-run a failed `mf-a` function for party `id` from the evidence, which consists of `id`'s messages only.
  A value is not reproducible if it depends on our secret data, or on messages from more than one party (which is what `collect` produces).

The classes are:

- `pub[]` (**public**): no failure can occur in the subgraph, and the value is reproducible.
  Since every message from another party can be invalid, such a node can only be computed from `public-data`.
  Anything computed purely from public data could also have been computed before the protocol started, so in practice `pub` nodes are mostly the public data itself.
- `prov[]` (**provable**): every failure that can occur in the subgraph can be attributed to a specific party, with evidence that a third party can verify given the public data; and the value is reproducible.
- `opq[]` (**opaque**: provable, but not reproducible): every failure in the subgraph is provable, but the value is not reproducible (a verifier cannot see through it to recompute it).
  The node stays provable only as long as nothing fallible is built on top of it: if a later function fails because of this value, a verifier cannot re-run that function, because it cannot recompute its input.
- `att[]` (**attributable**): every failure that can occur can be attributed to a specific party, but for some of them we cannot construct evidence that a third party can verify.
- `unatt[]` (**unattributable**): a failure may occur that cannot be attributed to a specific party.

The classes are ordered by how much they promise. "Any X graph is Y" means X promises everything Y does:

- any `pub[]` graph is `prov[]`;
- any `prov[]` graph is `opq[]` (`opq` promises the same about failures, but nothing about reproducibility);
- any `opq[]` graph is `att[]`;
- any `att[]` graph is `unatt[]`;
- so any graph is `unatt[]`.

We will write `pub > prov > opq > att > unatt`, and call a class *stronger* if it is further left.
When a rule below requires an argument of class `x`, an argument of any stronger class also matches.


## Provability and attributability propagation

The class of every node is computed from the classes of its arguments and the kind of its function.
Let `weakest` be the **weakest class among all the arguments** of a node (scalar and mapping alike).

**General rule: public in, public out.** If all arguments are `pub` (`weakest = pub`), the result is `pub`,
whatever the kind of the function. A function of public data alone cannot fail because of another party's behaviour; if it does fail, the public data was bad, which is a misconfiguration (a runtime error), not a protocol failure.

The rules for each function below apply when `weakest` is weaker than `pub`.

### Dependencies

A node's class describes two things: which failures can prevent the node from being computed, and whether its value is reproducible. A dependency affects only the first: if the dependency's subgraph fails, the node is never computed; but the dependency's value does not enter the node's value, so it cannot make that value non-reproducible.

So for a dependency we only look at its *failure part*, which is its class with reproducibility forgotten:

```ignore
fail(pub)   = pub
fail(prov)  = prov
fail(opq)   = prov
fail(att)   = att
fail(unatt) = unatt
```

The class of a node with dependencies is computed in two steps: first by the rules below, from its arguments only, as if there were no dependencies; then it is replaced by the weakest of that result and `fail(d)` for every dependency `d`.

For example, in
```ignore
xs     = collect(x_valid, all_parties)  // opq[s]
sent_y = send(:y, y, all_parties) when xs
```
with `y` of class `prov`, the send is `prov`, not `opq`: any failure before `xs` is provable, and the value of `sent_y` does not depend on the collected messages.
A dependency on an `att` node, on the other hand, would make the send `att`.

This also matches how evidence is verified. To check a failure in a node's subgraph, the verifier only re-runs the functions on the path from the blamed party's messages to the failure, using arguments, never dependencies: dependencies only affect *when* something is computed, not *what*.

### Scalar functions

```ignore
sf-inf: weakest
sf-u:   unatt
sf-a:   att if weakest >= att, else unatt
```
An infallible function adds no new failures, so its result is exactly as good as its weakest argument.
An unattributable failure makes everything downstream unattributable.

A fallible scalar function is never provable. In principle a scalar function could blame a party using only that party's messages, and then the failure could be proven; but nothing prevents its body from also using other parties' data, and the framework cannot check that.
If a check only needs one party's messages, it should be done beforehand in an `mf-a` function for that party, where provability is tracked.

### Mapping functions

```ignore
mf-inf: weakest
mf-u:   unatt
mf-a:   prov if weakest >= prov,
        att  if weakest >= att,
        else unatt
```
`mf-a` is where provability is *created*. If entry `id` fails, the blame is on `id`.
If every input is reproducible (`weakest` is `prov` or stronger), the evidence is the messages from `id` that went into the computation, and the verifier re-runs the function on them.
If some input is not reproducible (`opq`), the verifier cannot re-run the function, so the failure is only attributable.

### Forks and merges

```ignore
fork:  both outputs get the class an `sf` of the same kind would get
merge: weakest
```
A fork is a scalar function with two outputs, so the scalar rules apply to it,
with `fork-inf`, `fork-u` and `fork-a` kinds; which output is created is determined by the inputs, so it does not affect reproducibility.

For `merge`, either branch can be the one that is computed, so a failure on either branch can prevent the merge from happening, and the merged value contains values from either branch.
So the result is the weakest of the two arguments.

Note that this relies on the arguments being mutually exclusive.
If both arguments could be computed and `merge` fired on whichever came first, the result would depend on the order in which the branches finish, just like the result of `collect` depends on the order in which messages arrive.
It would then not be reproducible, and `merge` would have to follow the same rule as `collect` (`prov` becomes `opq`).
With mutually exclusive arguments, which branch is taken is decided by the fork's inputs, so reproducibility is preserved.

```ignore
first-of(d1, d2) -> fail(weakest)[sent]
```
`first-of` has no value, so, like any `sent` node, it is always reproducible, and only the failure part of its arguments' classes matters: a failure on either path can affect when it becomes available.

In the error-round example above, assuming `fork_check`, `sf_prove` and `sf_resolve` are infallible and `mf_verify` is `mf-a`, and `xs` is a collected `opq[s]`:

```ignore
ok | bad   = fork_check(xs)                                        // opq[s], opq[s]
proof      = sf_prove(secret-data) when bad                        // opq[s]
sent_proof = send(:proof, proof, all_parties)                    // fail(opq) = prov -> prov[sent]
verified   = mf_verify(public-data, x, proofs) when bad            // mf-a, weakest = prov, fail(bad) = prov -> prov[m]
all_ok     = collect(verified, P)                                  // opq[s]
resolved   = sf_resolve(all_ok) when sent_proof                    // opq[s]
result     = merge(ok, resolved)                                   // opq[s]
```
The initially unattributable failure has been turned into a provable one.

### Collecting

```ignore
collect: opq      if weakest is prov,
         weakest  otherwise
```
`collect` itself does not fail (it just waits for a quorum), so it keeps the failures of its argument as they are.
But the collected value combines values that depend on messages from several parties, so it is no longer reproducible: a provable mapping becomes an `opq` scalar.
(A `pub` mapping stays `pub`, since it contains no messages at all; though collecting public
data is pointless, as discussed above.)

### Sending and receiving

```ignore
send(:L, s, P)                    -> fail(weakest)[sent]
send(@L, m, P)                    -> fail(weakest)[sent]
send-forwarded(:L, fwd, P, P)     -> fail(weakest)[sent] == prov[sent]
```
Sending is unconditional and delivery is not checked, so the send itself never fails.
But a send only happens once the value being sent has been computed, so any failure that could prevent that value from being computed can also prevent anything that waits on the send.
On the other hand, a `sent` node carries no value, so it is always reproducible. Hence the result takes the failure part of its argument's class.
(Since a `sent` node is always reproducible, `fail` does not change its class, so a `sent` node used as a dependency contributes its class as is.)
(For `send-forwarded`, the only argument is the `fwd`, which comes straight from a `receive-forwardable` leaf, so `weakest = prov`. As for any node, unattributable failures elsewhere can still weaken it through its dependencies.)

```ignore
receive(:L)                                                          -> prov[m]
receive(@L)                                                          -> prov[m]
receive-forwardable(L)                                               -> prov[fwd]
receive-forwarded(:L_forwarded, L_original, P_senders, Q_forwarders) -> prov[m]
unpack-forwardable(fwd)                                              -> prov[m]
```
A received message may be invalid (e.g. fail to deserialize), and that is the sender's fault.
For the protocol writer, all that matters is that anything that comes out of a `receive-*` node can be included in the evidence in case of a failure.
How that is achieved (with signatures) is the subject of the next chapter.

### Leaves

```ignore
public-data is pub[s]
secret-data is opq[s]
```
Public data is known to every verifier. Secret data cannot fail, but a verifier does not have it,
so anything fallible computed from it cannot be proven.

### Example

Annotating the RNG example from the beginning of the chapter, assuming `sf_rng` and `sf_sum` are
infallible and `mf_check_range` is `mf-a`:

```ignore
my_x    = sf_rng(secret-data)                            // sf-inf,  weakest = opq   -> opq[s]
sent_x  = send(:x, my_x, all_parties)                    // send,    fail(opq)       -> prov[sent]
x       = receive(:x)                                    //                          -> prov[m]
x_valid = mf_check_range(public-data, x)                 // mf-a,    weakest = prov  -> prov[m]
xs      = collect(x_valid, all_parties)                  // collect, weakest = prov  -> opq[s]
result  = sf_sum(public-data, xs) when sent_x            // sf-inf,  weakest = opq   -> opq[s]
```
The output is `opq[s]`: every failure that can happen in this protocol is provable.
If instead `sf_sum` could fail with an attributable error (say, if it checked something across all
contributions), it would be `sf-a` with `weakest = opq`, giving `att[s]`: still attributable,
but no longer provable.


## Enforcing guarantees with types

The classes are meant to be tracked by the Rust type system rather than computed at runtime.
Each node type carries its class as a type parameter, and the functions that create nodes (the builder API) have signatures that implement the rules above.
Then traits like `ProvableProtocol` or `AttributableProtocol` can only be implemented for a protocol whose output node has the corresponding class, and therefore (by the propagation rules) only if every node it depends on satisfies the corresponding requirements.
A protocol that accidentally introduces an unprovable failure becomes a compilation error rather than a runtime surprise.
