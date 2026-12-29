# Writing a protocol

Let us build a slightly more sophisticated distributed RNG protocol based on the example from the previous chapter.
We will also add a private and a shared input for illustrative purposes.
The full executable example for this chapter is located in `book-examples/src/distributed_rng.rs`.
Here we review it in parts.

## Graph notation

In our notation the protocol looks like
```py
# Private inputs:
# - the nonce modulus `y`
# Public shared inputs:
# - the random share modulus `x`
# - the set of all participants `P`

my_b = RNG() % x # a part of the total random number
my_r = RNG() % y # a random nonce

# We commit to the value `b` using a random nonce `r`.
# To avoid overcomplicating the example, the "commitment" is just an addition.
my_c = my_b + my_r

# Broadcast the commitment
c_broadcasted = <broadcast>(:c, my_c, P)
c[*] = <receive>(*, :c)

all_c = <collect>(c, P)
    when c_broadcasted

# Only after we sent out our commitment and got back all the other commitments,
# we can send the random part and the nonce
b_broadcasted = <broadcast>(:b, my_b, P)
    when all_c
r_broadcasted = <broadcast>(:r, my_r, P)
    when all_c

b[*] = <receive>(*, :b)
r[*] = <receive>(*, :c)

commitment_correct[*] =
    if b[*] + r[*] != c[*]:
        return <sender-attributable error>

all_commitment_correct = <collect>(commitment_correct, P)
    when b_broadcasted, r_broadcasted

all_b = <collect>(b, P)
    when b_broadcasted

result = sum(values(all_b)) % x
    when all_commitment_correct
```


## `Protocol` implementation

The core of the protocol definition in `ayatori` is an imlementation of [`Protocol`](protocol_author_api::Protocol).
This trait defines a protocol that may be executed in a session.

```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:protocol}}
```

First we declare the types for the protocol.
[`PrivateData`](protocol_author_api::Protocol::PrivateData) contains the protocol inputs that are not available to other parties (e.g. secret keys).
[`SharedData`](protocol_author_api::Protocol::SharedData), on the contrary, is the part of the protocol inputs that are reproducible by any other party in the protocol (or an outside observer).
[`BuildData`](protocol_author_api::Protocol::BuildData) is the subset of the shared data that is necessary to build the protocol graph.
[`OutputNode`](protocol_author_api::Protocol::OutputNode) declares the type of the exit node of the protocol (that is, the return type of [`Protocol::build`](protocol_author_api::Protocol::build)).

We also need to provide two helper functions.
First, a way to get the build data from the shared data
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:protocol-build-data}}
```
In our case this is just the set of the protocol participants.

Second, a function returning the set of all participants (for the purpose of filtering incoming messages to prevent denial of service attacks).
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:protocol-participants}}
```

Finally, [`build()`](protocol_author_api::Protocol::build) is the method that builds the protocol graph.
It takes [`BuildContext`](protocol_author_api::BuildContext), containing the build data and some additional info (like the ID of the party the graph is being built for), and the input nodes (private and shared) in a [`ProtocolInputs`](protocol_author_api::ProtocolInputs) struct.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:protocol-build}}
```

We will now go through the graph building method section by section and match it with the graph notation we provided above.
You will notice that because of Rust's strictly typed nature, very limited reflection capabilities, and lack of some syntactic sugar, some statements will look a little awkward.

First we will extract the inputs of the protocol, including extracting modulus from the shared data tuple.
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-inputs}}
```

Now we can create the random number share `b`:
```py
my_b = RNG() % x
```
translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-b}}
```
[`compute_scalar_with_rng`](protocol_author_api::compute_scalar_with_rng) is a scalar computation node constructor.
We pass it a function that will be called when the node is being executed, and the list of arguments (here, just the external `x`).
The arguments are positional: inside the function, the actual values are fetched from the [`Args`](protocol_author_api::Args) object by their position in the list, so `args.get(0)` returns the value of `x`.
Note that you need to specify the type of the argument (`u32`), and it will be checked in runtime (unfortunately, a compile-time check is currently unavailable).

The nonce `r` is created in the same way:
```py
my_r = RNG() % y
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-r}}
```

With these two, we can calculate the commitment `c`:
```py
my_c = my_b + my_r
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-c}}
```
The calculation of `c` does not need an RNG, so it uses a different constructor, [`compute_scalar`](protocol_author_api::compute_scalar).

Now that we have our `c`, it is time to send it out.
```py
c_broadcasted = <broadcast>(:c, my_c, P)
c[*] = <receive>(*, :c)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-send-c}}
```
The first line declares a protocol message --- a format of a piece of data that will be sent to other nodes or received from them.
That includes the message name (which must be unique among other messages, but lives in a separate namespace from slot names) and the message type (which, naturally, must be `serde`-(de)serializable).
The next line broadcasts the value from the node `my_c` using the message format `message_c` to `all_parties`.
And finally, we declare that we also expect to receive messages of the format `message_c`, with them being stored in the mapping node `c`.
The last two lines almost directly correspond to the graph notation.

Before we do anything, we must wait until we receive all the commitments.
```py
all_c = <collect>(c, P)
    when c_broadcasted
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-collect-c}}
```
Again, the Rust version is pretty much identical to the graph notation.

The dependency on `c_broadcasted` illustrates an important nuance related to the specifics of translating graph notation to actual code.
While it is easy to start thinking of the graph notation as a list of instructions, one must remember that it is *declarative*, not imperative.
In order for the `broadcast()` to be included in the graph, `c_broadcasted` must be used somewhere as an argument or a dependency, otherwise Rust compiler will complain about an unused variable (and rightly so).
Attaching it to `collect()` specifically is a stylistic choice (for this protocol, at least).

After we got all the commitments, we send out `b` and `c`:
```py
b_broadcasted = <broadcast>(:b, my_b, P)
    when all_c
r_broadcasted = <broadcast>(:r, my_r, P)
    when all_c
b[*] = <receive>(*, :b)
r[*] = <receive>(*, :c)
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-send-b-r}}
```
The statements here have all been discussed previously.

After receiving `b` and `r` for each ID, we can check the corresponding commitment:
```py
commitment_correct[*] =
    if b[*] + r[*] != c[*]:
        return <sender-attributable error>
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-check-commitment}}
```
When for some ID, `c[ID]`, `b[ID]`, and `r[ID]` are available, the closure will be called with the arguments at positions 0, 1, and 2 set to these values.
If the check fails, we return a new [`SenderError`](protocol_author_api::SenderError), because the party that sent mismatched values is at fault.

Note that if an error is returned, the result is *not* saved to `commitment_correct`, and therefore the following `collect` will never be able to execute (since it requires elements from all parties).
The execution environment can detect it, and terminate the execution with the corresponding status.

Finally, after all the checks have succeeded, we can calculate and return the result:
```py
all_commitment_correct = <collect>(commitment_correct, P)
    when b_broadcasted, r_broadcasted
all_b = <collect>(b, P)
    when b_broadcasted
result = sum(values(all_b)) % x
    when all_commitment_correct
```
which translates to
```rust,ignore
{{#include ../../book-examples/src/distributed_rng.rs:build-finalize}}
```

An important detail here is the usage of [`Args::get_map`](protocol_author_api::Args::get_map).
Since the first argument comes from the node `all_b`, which is a result of `collect()`, its value is not just an opaque value as a computation result would be, but a `BTreeMap<Id, T>`, where `T` must be specified by the user when calling `get_map()`.

That is it, the protocol is now ready for execution --- see [the next chapter](running_a_protocol.md) for details.
