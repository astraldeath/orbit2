# Orbit2

Orbit2 is an experimental proof-of-work system for web browsers. It lets
a server ask a browser to do some work before accepting a request.

The server sends a 32-byte challenge, and the browser searches for two
sets of numbers that satisfy the [pairing rules](#how-the-search-works).
Once it finds a match, the browser sends back a 72-byte proof. The server
can check those numbers directly without repeating the search.

[Try Orbit2 in your browser](https://astraldeath.github.io/orbit2/).
The demo generates a challenge and verifies the proof on your device.
To see how a server checks the proof, you can run the counter below.

## Run the counter locally

You'll need Zig 0.17.1 and Node.js 24. The example and tests use Node's
built-in modules, so there's nothing else to install.

From the repository root, build Orbit2 and start the example server.

```sh
zig build -Dcpu=baseline
node example/server.mjs
```

Open [the counter](http://127.0.0.1:8097/) and click **Increment**.
Each time you click, the browser solves a fresh challenge. Once the
server verifies the proof, it adds one to the counter.

To change the difficulty, set `ORBIT2_DIFFICULTY` to an integer from
32 to 40 before starting the server.

The server only accepts local connections. All tabs share one counter,
and you can see its value in the terminal. Restarting the server clears
the counter, pending challenges and receipts.

## Use Orbit2 in a browser

The build puts the client, workers and WebAssembly modules in
`zig-out/web/`. Serve these files together over HTTPS, using
`application/wasm` for WebAssembly and `text/javascript` for JavaScript.
The example below assumes you serve that directory at `/pow/`.

```js
import { Client } from '/pow/orbit2.js';

const client = new Client();
addEventListener('pagehide', () => client.dispose());

export async function solve(challenge, signal) {
  const { proof } = await client.solve({ challenge, signal });
  return proof;
}
```

Pass the challenge from your server as a 32-byte `Uint8Array`. You can
reuse the same client across requests as long as you wait for one search
to finish before starting the next. If you need to cancel a request, pass
an `AbortSignal` as the second argument to the function above.

By default, the client stops after 64 trials or 60 seconds, whichever
comes first.

### Choosing the difficulty

The difficulty is the number of low bits that must match in the two
hashes. You can choose any integer from 32 to 40. The default is 35.
For example, to require 37 bits, use the same setting on both ends.

```js
// browser
const { proof } = await client.solve({ challenge, difficulty: 37 });

// server
const valid = verify(challenge, proof, 37);
```

Choose the difficulty on the server and save it with the challenge.
Send both to the browser. When checking the proof, use the value you
saved. A proof only works at the difficulty it was made for.

Each additional bit halves the chance that a random pair matches.
Even at 32 bits, the browser still has to build the search tables.
Harder challenges are more likely to hit the trial or time limit.
All settings use the same 40.5 MiB of search tables and the same
72-byte proof.

### Using more than one worker

The workers share 40.5 MiB of search tables, so adding a second worker
won't double the memory needed for the search. Each worker still needs
some memory of its own.

Without cross-origin isolation, the client uses one worker. To let it
use up to four, serve the page and its workers with these headers.

```http
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

## Verify a proof on the server

In Node.js, pass the original challenge and the browser's proof to
`verify`. Both arguments can be Node.js buffers or `Uint8Array` values.

```js
import { verify } from 'orbit2-pow/server';

const valid = verify(challenge, proof);
```

Use the challenge you saved on the server as the first argument, even
though the proof includes a copy. That way you can check that the
browser solved the challenge you issued.

`verify` runs synchronously and returns `false` if the challenge isn't
32 bytes, the proof isn't 72 bytes or the proof is invalid for that
challenge. Each Node.js worker loads `verify.wasm` once, and the module
uses a single 64 KiB page of memory.

If you're using the native library, include [orbit2.h](orbit2.h) and
link against `orbit2-pow`. Pass the expected difficulty as the last argument
to `o160_verify(challenge, 32, proof, 72, difficulty)`. It returns 1 for a valid
proof.

To package the browser client and Node.js verifier together as
`orbit2-pow`, run `npm pack` after building.

### Accepting a request only once

The verifier checks the proof, but only your server knows whether the
challenge has expired or has already been used.

Check the user's identity before issuing a challenge and tie it to
their session and the action they want to perform. When the proof
comes back, check that the challenge is still valid and unused.

The [counter example](example/gateway.mjs) keeps a random 32-byte
challenge for each operation ID. Challenges expire after two minutes.
When the browser sends back a proof, the server calls
`verify(entry.challenge, proof, entry.difficulty)` and replaces the challenge with a
receipt before incrementing the counter. If the reply gets lost, the
browser can check the receipt for up to a day while the server is running.

The example uses one local session and keeps everything in memory.
For a persistent counter, check permissions again and save the change
and receipt in the same database transaction that consumes the challenge.

## How the search works

The browser needs to find two groups of six indices, one on the left
and one on the right. Each group is called a *witness*. Both sides use
the same challenge and trial number, with one byte in the SHA-256 input
to distinguish the left side from the right.

### Finding a witness

Each witness consists of three pairs of indices, A, B and C. For each
index, the solver reads two values, `x` and `y`, from its hash. The
index's position in the witness determines which bits to read. Two
indices can form a pair if their `x` values match.

Each pair also has a key. The solver multiplies the two indices in a
binary field, then XORs the product with both `y` values to get the key.

The solver starts by looking for pairs A and B with the same 20-bit
key. Once it finds them, it hashes their four indices together with
the shared key to work out which key it needs for C.

The hash and shared key give the solver 16 starting values. For each
one, it repeats `x = x * x - 2` 160 times, rounding the multiplication
and subtraction separately to double precision. It then XORs the bit
patterns of all 16 results with the hash. The low 21 bits give the
target key for C.

### Matching the two sides

Once the solver finds a matching pair for C, it hashes the
completed witness. Two witnesses form a proof when they come
from opposite sides and their hashes match in the low `difficulty` bits. If
there's no match, the solver tries again with the next trial number.

## Proof format

A proof is 72 bytes long. All integers are little-endian.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 5 | Fixed header `43 50 57 94 14` |
| 5 | 1 | Difficulty in bits (32 to 40) |
| 6 | 32 | Challenge |
| 38 | 4 | Trial number |
| 42 | 15 | Left witness |
| 57 | 15 | Right witness |

Each witness packs six 20-bit indices, each between 0 and 786,431.
You can find the encoding and key calculations in
[src/protocol.zig](src/protocol.zig) and the floating-point calculation
in [src/orbit.zig](src/orbit.zig).

## Run the tests

After building Orbit2, run the native, WebAssembly and server tests
from the repository root.

```sh
zig build test
node tests/wasm.mjs
node --test tests/server.mjs tests/gateway.mjs
```

The first proof in [tests/vectors.json](tests/vectors.json) takes one
trial to find. The second takes two, so the tests also cover retries.
[tests/difficulty.json](tests/difficulty.json) covers the other eight settings.

## Compare verification times

```sh
zig build benchmark -Dcpu=baseline
node bench/verify.mjs
```

The benchmark checks the same proofs with the native library, the
server's WebAssembly module and the JavaScript verifier in
`orbit2-pow/verify`. It then flips one bit in each proof and repeats
the checks.

For each verifier, you'll see the time per check in nanoseconds for
nine runs and the median across those runs. The timings exclude startup
and HTTP requests.

By default, the benchmark reads `tests/vectors.json`. To use your own
proofs, pass the path to a file in the same format as the first argument
to `node bench/verify.mjs`. The file can contain up to 128 proofs.

## Publishing a release

Set the version in `package.json` and push the matching tag, such as
`v0.1.0-rc.1`. Once the tests pass on Linux, macOS and Windows, GitHub
Actions attaches the native libraries and npm package to the release
and publishes `orbit2-pow` to npm. Prereleases use `next` on npm and
stable releases use `latest`.
