# Orbit2

Orbit2 is a proof-of-work system for web browsers. The server sends
a 32-byte challenge to the browser, which searches for two sets of
six indices. Each set must follow the pairing rules in src/protocol.zig, and the
hashes of the two sets must match in their low 35 bits.

## Proof format

The first six bytes are `43 50 57 94 14 00`, followed by the 32-byte
challenge, a four-byte trial number and the left and right witnesses.
Each 15-byte witness holds six 20-bit indices from 0 to 786,431.
All integers are little-endian.

See `src/protocol.zig` for the encoding and key calculations.
The two proofs in `tests/vectors.json` took one and two trials,
respectively.

Run `zig build test` to check the verifier.
