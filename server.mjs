import { readFileSync } from 'node:fs';
import { isUint8Array } from 'node:util/types';

const bytes = readFileSync(new URL('./zig-out/server/verify.wasm', import.meta.url));
const { memory, __heap_base, check } = new WebAssembly.Instance(new WebAssembly.Module(bytes))
  .exports;

// the verifier never allocates, so we can use the first 104 bytes of the heap
const base = __heap_base.value;
const input = new Uint8Array(memory.buffer, base, 104);

export function verify(challenge, proof, difficulty = 35) {
  if (
    !Number.isInteger(difficulty) || difficulty < 32 || difficulty > 40 ||
    !isUint8Array(challenge) ||
    challenge.length !== 32 ||
    !isUint8Array(proof) ||
    proof.length !== 72
  )
    return false;

  input.set(challenge);
  input.set(proof, 32);
  return check(base, base + 32, difficulty) === 1;
}
