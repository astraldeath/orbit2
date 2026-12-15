import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify } from 'orbit2-pow/server';
import { verify as javascript } from 'orbit2-pow/verify';
import vectors from './vectors.json' with { type: 'json' };

test('server module has one page and no solver', () => {
  const bytes = readFileSync(new URL('../zig-out/server/verify.wasm', import.meta.url));
  const mod = new WebAssembly.Module(bytes);
  assert.deepEqual(WebAssembly.Module.imports(mod), []);
  const api = new WebAssembly.Instance(mod).exports;
  assert.deepEqual(Object.keys(api).sort(), ['__heap_base', 'check', 'memory']);
  assert.equal(api.memory.buffer.byteLength, 65536);
  assert.throws(() => api.memory.grow(1), RangeError);
});

test('server and JavaScript verifiers agree on every single-bit change', async () => {
  for (const row of vectors) {
    const challenge = Buffer.from(row.challenge, 'hex');
    const proof = Buffer.from(row.proof, 'hex');
    const p = { algorithm: 'O160', width: 20, extra: 0, challenge };
    assert.equal(verify(challenge, proof), true);
    assert.equal(await javascript(p, proof), true);
    for (let i = 0; i < 576; i++) {
      const copy = Buffer.from(proof);
      copy[i >> 3] ^= 1 << (i & 7);
      assert.equal(verify(challenge, copy), false);
      assert.equal(await javascript(p, copy), false);
    }
    assert.equal(verify(new Uint8Array(challenge), new Uint8Array(proof)), true);
    assert.equal(verify(Buffer.alloc(32), proof), false);
    for (const invalid of [null, {}, new Uint16Array(32), Buffer.alloc(31), Buffer.alloc(33)])
      assert.equal(verify(invalid, proof), false);
    for (const invalid of [null, {}, new Uint16Array(72), Buffer.alloc(71), Buffer.alloc(73)])
      assert.equal(verify(challenge, invalid), false);
  }
});
