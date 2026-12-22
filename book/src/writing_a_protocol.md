# Writing a protocol

Let us build a slightly more sophisticated distributed RNG protocol based on the example from the [User-facing representation](formalism.md) chapter: a commit-reveal scheme, where every party first commits to its contribution, and reveals it only after it has received everyone else's commitments.
We will also add a private and a shared input for illustrative purposes.
The full executable example for this chapter is located in `book-examples/src/distributed_rng.rs`.
Here we review it in parts.

## Graph notation

In the notation of the [User-facing representation](formalism.md) chapter the protocol looks like
```ignore
// Public data:
// - the random share modulus `x`
// - the set of all participants `P`
// Secret data:
// - the nonce modulus `y`
// - the RNG

my_b = sf_sample(secret-data, x)       // a part of the total random number, `RNG() % x`
my_r = sf_sample(secret-data, y)       // a random nonce, `RNG() % y`

// We commit to the value `b` using a random nonce `r`.
// To avoid overcomplicating the example, the "commitment" is just an addition.
my_c = sf_add(my_b, my_r)

// Broadcast the commitment
c_broadcasted = send-broadcast-message(:c, my_c, P)
c = receive-broadcast-message(:c)

all_c = collect(c, P) when c_broadcasted

// Only after we sent out our commitment and got back all the other commitments,
// we can send the random part and the nonce
b_broadcasted = send-broadcast-message(:b, my_b, P) when all_c
r_broadcasted = send-broadcast-message(:r, my_r, P) when all_c

b = receive-broadcast-message(:b)
r = receive-broadcast-message(:r)

// mf-a: fails with an error blamed on `id` if `b[id] + r[id] != c[id]`
commitment_correct = mf_check_commitment(c, b, r)

all_commitments_correct = collect(commitment_correct, P)
    when b_broadcasted, r_broadcasted
all_b = collect(b, P)

result = sf_sum(x, all_b) when all_commitments_correct
```

Note that we send the messages to ourselves too, so our own contribution is collected along with everyone else's.

Following the propagation rules, `c`, `b` and `r` are `prov[m]` (received messages), and so is `commitment_correct` (an `mf-a` function of provable arguments).
`my_b`, `my_r` and `my_c` are `opq[s]`, since they depend on our secret data.
Collecting provable mappings gives `opq[s]` nodes, so the result is `opq[s]`: every failure that can happen in this protocol is provable.


## `Protocol` implementation

A protocol in `ayatori` is defined by an implementation of [`Protocol`](protocol_author_api::Protocol).
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:protocol}}
```

[`Class`](protocol_author_api::Protocol::Class) is the class of the protocol's output node, that is, the guarantee the protocol gives about its failures.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:class}}
```
The class is checked at compile time: if we accidentally added an operation that produces a failure that is not provable, the output node would have a weaker class, and [`build()`](protocol_author_api::Protocol::build) below would not compile.
Since the class is declared in the protocol type, a protocol can be required to give a certain guarantee with a trait bound like [`ProvableProtocol`](protocol_author_api::ProvableProtocol) or [`AttributableProtocol`](protocol_author_api::AttributableProtocol).

[`SharedData`](protocol_author_api::Protocol::SharedData) is the public data of the protocol, known to and identical for all the parties.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:shared-data}}
```
In our case it is the modulus `x` and the group of the participants.
We also need to provide a way to get the set of all participants from it (for the purpose of filtering incoming messages to prevent denial of service attacks).
The shared data is also what is needed (along with the evidence itself) to verify an evidence of malicious behavior.

[`PrivateData`](protocol_author_api::Protocol::PrivateData) is the data known only to the party executing the session.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:private-data}}
```
Unlike the shared data, which is accessible when the graph is built, the private data is only available during the execution, as values of [`secret_input`](protocol_author_api::secret_input) nodes, identified by their names.
[`make_secret_inputs()`](protocol_author_api::Protocol::make_secret_inputs) decomposes it into the values of these nodes.
Keeping the private data out of the graph building ensures that the graph (which is rebuilt by whoever verifies an evidence) does not depend on it.

[`Output`](protocol_author_api::Protocol::Output) is the type of the protocol's result.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:output}}
```

And finally, [`build()`](protocol_author_api::Protocol::build) is the method that builds the protocol graph and returns its output node.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build}}
```
It takes the shared data and a [`BuildContext`](protocol_author_api::BuildContext), which contains the ID of the party for which the graph is being built.
Note that the graph can be different for different parties.

We will now go through the graph building method section by section and match it with the graph notation we provided above.

First we create the inputs of the graph: the public modulus `x`, the secret nonce modulus `y`, and the RNG.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-inputs}}
```
Note the types of the nodes: [`public_input`](protocol_author_api::public_input) returns a `Node<Pub, Scalar<SP, u32>>`, while [`secret_input`](protocol_author_api::secret_input) and [`secret_rng`](protocol_author_api::secret_rng) return nodes of class [`Opq`](protocol_author_api::Opq).
We also get our own ID from the context; it will be needed when checking the commitments.

Now we can create the random number share `b`:
```ignore
my_b = sf_sample(secret-data, x)
```
translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-b}}
```
using a helper function
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:random-below}}
```
[`compute_scalar_opaque`](protocol_author_api::compute_scalar_opaque) creates a scalar computation node.
It takes the name of the node (which must be unique within the protocol, see [Explicit names](inner_workings.md#explicit-names)), the argument nodes, and the function that will be called when the node is executed.
The arguments are passed as a tuple of node references (or a single node reference), and the function receives a tuple of references to their values, so the argument types are checked at compile time.
An RNG node is special: instead of a reference, the function gets a fresh RNG by value, derived specifically for this call (see [Randomness](inner_workings.md#randomness)).

The suffix of the constructor determines the class of the node and the type of errors the function can return.
An `opaque` function is infallible (it can only return a [`NonAdversarialError`](protocol_author_api::NonAdversarialError), that is, a runtime or a spurious error), and accepts arguments of class [`Opq`](protocol_author_api::Opq) or stronger.
The constructors for the other classes ([`compute_scalar_public`](protocol_author_api::compute_scalar_public), [`compute_scalar_attributable`](protocol_author_api::compute_scalar_attributable) and so on) follow the propagation rules of the [User-facing representation](formalism.md#provability-and-attributability-propagation) chapter.

The nonce `r` is created in the same way:
```ignore
my_r = sf_sample(secret-data, y)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-r}}
```
Note that the same RNG node can be used several times; every call still gets its own independent RNG.

With these two, we can calculate the commitment `c`:
```ignore
my_c = sf_add(my_b, my_r)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-c}}
```

Now that we have our `c`, it is time to send it out.
```ignore
c_broadcasted = send-broadcast-message(:c, my_c, P)
c = receive-broadcast-message(:c)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-send-c}}
```
The first line creates a message channel with the label `c` and the message type `u32` (which, naturally, must be `serde`-(de)serializable).
The channel is split into two halves: the sending one and the receiving one.
Each half can only be used once, which ensures that we do not accidentally send two different messages with the same label.
The next line broadcasts the value from the node `my_c` to all the parties (including ourselves), and the last one declares that we also expect to receive messages from this channel, with them being stored in the mapping node `c`.

Before we do anything, we must wait until we receive all the commitments.
```ignore
all_c = collect(c, P) when c_broadcasted
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-collect-c}}
```
[`collect`](protocol_author_api::collect) waits until the mapping contains the entries for a quorum of the given group (in our case, all of the parties), and returns a scalar node containing a [`Collection`](protocol_author_api::Collection) of these entries.

The dependency on `c_broadcasted` (added with [`Node::when`](protocol_author_api::Node::when)) illustrates an important nuance related to the specifics of translating graph notation to actual code.
While it is easy to start thinking of the graph notation as a list of instructions, one must remember that it is *declarative*, not imperative.
In order for the broadcast to be included in the graph, `c_broadcasted` must be used somewhere as a dependency, otherwise Rust compiler will complain about an unused value (and rightly so).
Attaching it to `collect()` specifically is a stylistic choice (for this protocol, at least).

Note that `when()` consumes the node and returns a `Result`: a dependency can only be added to a node that is not yet used by other nodes, otherwise the graph would contain two different nodes with the same name.

After we got all the commitments, we send out `b` and `r`:
```ignore
b_broadcasted = send-broadcast-message(:b, my_b, P) when all_c
r_broadcasted = send-broadcast-message(:r, my_r, P) when all_c
b = receive-broadcast-message(:b)
r = receive-broadcast-message(:r)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-send-b-r}}
```
The statements here have all been discussed previously.

After receiving `b` and `r` for each ID, we can check the corresponding commitment:
```ignore
commitment_correct = mf_check_commitment(c, b, r)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-check-commitment}}
```
[`compute_mapping_provable`](protocol_author_api::compute_mapping_provable) creates a mapping computation node.
When for some ID, `c[ID]`, `b[ID]`, and `r[ID]` are available, the function will be called with that ID and these values.
If the check fails, we return a new [`SenderError`](protocol_author_api::SenderError), because the party that sent mismatched values is at fault.
Since we also receive our own messages, the check skips our own ID: otherwise, a party that sent an invalid commitment would also report an error against itself.
(This is a temporary workaround; eventually the messages to ourselves will be short-circuited, and the function will not be called for our own ID at all.)
Since all the arguments are provable (that is, a third party can reproduce them from the messages of the guilty party), the failure is provable too: the party that detects it will get an evidence that can be published and verified by anyone who has the shared data.
If we passed, say, our secret input as an argument, the code would not compile, and we would have to use [`compute_mapping_attributable`](protocol_author_api::compute_mapping_attributable) instead, making the failure attributable, but not provable.

Note that if an error is returned, the result is *not* saved to `commitment_correct`, and therefore the following `collect` will never be able to execute (since it requires elements from all parties).
The execution environment can detect it, and terminate the execution with the corresponding status.

Finally, after all the checks have succeeded, we can calculate and return the result:
```ignore
all_commitments_correct = collect(commitment_correct, P)
    when b_broadcasted, r_broadcasted
all_b = collect(b, P)
result = sf_sum(x, all_b) when all_commitments_correct
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-finalize}}
```

That is it, the protocol is now ready for execution --- see [the next chapter](running_a_protocol.md) for details.

## Other tools

This example does not need them, but other protocols may use:

- [`compute_fork_public`](protocol_author_api::compute_fork_public) (and its other variants) and [`merge`](protocol_author_api::merge) to take one of two paths depending on the data (e.g. for error rounds);
- [`first_of`](protocol_author_api::first_of) for a dependency that can be satisfied in either of two ways;
- [`forwarded_message`](protocol_author_api::forwarded_message) to forward the messages received from other parties, with their signatures intact, so that functions of the forwarded values are provable;
- [`with_prefix`](protocol_author_api::with_prefix) to use the same graph-building code several times in one protocol (e.g. a sub-protocol).

See the [formalism](formalism.md) chapter for their semantics.
The `ayatori-rbc` crate (reliable broadcast) is an example of a protocol that uses forwarding and `first_of`.
