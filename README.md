# Orbit2

Orbit2 is a proof-of-work system for web browsers. The server sends
a 32-byte challenge to the browser, which searches for two sets of
six indices. Each set must follow the pairing rules below, and the
hashes of the two sets must match in their low 35 bits.

The solver uses 40.5 MiB for its search tables, in addition to the
memory the browser allocates for each worker. All the workers share
these tables, so adding a second worker won't double the memory
needed for the search.

Once the browser finds a match, it sends a 72-byte proof containing
all twelve indices. The server can check them directly without having
to build the tables itself.

The protocol is currently experimental.

## Finding a proof

Each trial has two sides, left and right. Both use the same challenge
and trial number. We change one byte in the input to SHA-256 to tell
the two sides apart.

On each side we look for three pairs of indices, A, B and C. For
each index we take two values, `x` and `y`, from its hash. The position
of the index tells us which bits to use. Two indices can form a pair
if their `x` values match.

Each pair also has a key. To compute it, we multiply the two indices
in a binary field, then XOR the result with both `y` values.

A and B must have the same 20-bit key. When we find a match, we hash
the four indices along with their shared key. The hash and key give
us 16 starting values. For each one, we repeat `x = x * x - 2` 160
times, rounding the product and the difference separately to double
precision.

We XOR the bit patterns of the 16 results with the hash. The low 21
bits tell us which key to look for in C.

The three pairs together form a *witness*. We hash each witness
and keep the low 35 bits. A match between the two sides gives us a
proof. If we find no match, we try the next trial number.

## Building and testing

Use Zig 0.17.1 to build the native library and WebAssembly modules.
The example and tests run on Node.js 24 with no extra packages.

```sh
zig build -Dcpu=baseline
zig build test
node tests/wasm.mjs
node --test tests/server.mjs tests/gateway.mjs
```

Run `node example/server.mjs` and open
[the counter](http://127.0.0.1:8097/). Each time you add one to the
counter, the browser solves a new challenge and the server checks
the proof. The server only accepts local connections, and all tabs
share one test account.

The example uses Node's built-in SQLite module to store the counter
and receipts in `zig-out/pilot.sqlite`. Some Node 24 releases print
a warning because they still mark this module as experimental.

## Using the browser client

The build puts the client, workers and WebAssembly modules in
`zig-out/web/`. Serve them from the same directory over HTTPS, using
`application/wasm` for the WebAssembly modules and `text/javascript`
for the JavaScript files. The example below assumes you serve
that directory at `/pow/`.

```js
import { Client } from '/pow/orbit2.js';

const client = new Client();
addEventListener('pagehide', () => client.dispose());

export async function solve(challenge, signal) {
  const { proof } = await client.solve({ challenge, signal });
  return proof;
}
```

Pass the server's challenge as a 32-byte `Uint8Array`. You can reuse
the same client for multiple challenges, but it can only work on
one at a time. By default, it stops after 64 trials or 60 seconds,
whichever comes first.

To let up to four workers share the solver's tables, serve the page
and workers with the following headers.

```http
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

Without cross-origin isolation, the client uses one worker.

Run `npm pack` after building to package the browser client and Node.js
verifier together as `orbit2-pow`.

## Verifying a proof

In Node.js, pass the challenge you issued and the proof you received
as buffers or `Uint8Array` values. Use the challenge you saved on the
server, even though the proof contains a copy of it.

```js
import { verify } from 'orbit2-pow/server';

const valid = verify(challenge, proof);
```

The server loads `verify.wasm` once per Node.js worker. It uses a
single 64 KiB page of memory and runs synchronously. The call returns
`false` if the challenge isn't 32 bytes, the proof isn't 72 bytes or
the proof doesn't match the challenge.

For native applications, include `orbit2.h` and link against
`orbit2-pow`. The call `o160_verify(challenge, 32, proof, 72)` returns
1 for a valid proof.

The verifier can't tell whether a challenge has expired or has already
been used. Your server should issue each challenge for a specific
session and action, check that it's still valid and accept it only once.

In `example/gateway.mjs`, the server marks the challenge as used, adds
one to the counter and saves a receipt in one SQLite transaction.
If the reply gets lost, the browser can look up the receipt using the
same operation ID.

In your own application, check the user's identity before issuing a
challenge and check their permissions again inside the transaction.

## Timing the verifiers

```sh
zig build benchmark -Dcpu=baseline
node bench/verify.mjs
```

The benchmark compares the native library, the server WASM module
and the JavaScript verifier in `orbit2-pow/verify`. It checks the same
proofs one at a time, then repeats the test with one bit changed in
each proof. It reports the time per check in nanoseconds for nine
runs and their median. Startup, HTTP and SQLite are outside the timer.

By default it uses `tests/vectors.json`. You can pass another file in
the same format with up to 128 proofs.

## Proof format

The first six bytes are `43 50 57 94 14 00`, followed by the 32-byte
challenge, a four-byte trial number and the left and right witnesses.
Each 15-byte witness holds six 20-bit indices from 0 to 786,431.
All integers are little-endian.

See `src/protocol.zig` for the encoding and key calculations.
The two proofs in `tests/vectors.json` took one and two trials,
respectively.
