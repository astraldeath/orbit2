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

## Proof format

The first six bytes are `43 50 57 94 14 00`, followed by the 32-byte
challenge, a four-byte trial number and the left and right witnesses.
Each 15-byte witness holds six 20-bit indices from 0 to 786,431.
All integers are little-endian.

See `src/protocol.zig` for the encoding and key calculations.
The two proofs in `tests/vectors.json` took one and two trials,
respectively.
