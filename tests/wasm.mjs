import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { team, assist } from '../zig-out/web/team.mjs';
import { verify } from '../zig-out/web/verify.js';

function exercise(api, vector, scalar = false) {
  const difficulty = vector.difficulty ?? 35;
  const args = [148, 20, difficulty];
  assert.equal(api.workspaceSize(148, 20, 31), 0);
  assert.equal(api.workspaceSize(148, 20, 41), 0);
  assert.equal(api.solve(148, 20, 291, 1), 1);
  assert.equal(api.workspaceSize(0x81, 20, 35), 0);
  assert.equal(api.solve(...args, 65), 1);
  const size = api.workspaceSize(...args);
  assert.equal(size, 42467328);
  const need = api.workspacePtr() + size - api.memory.buffer.byteLength;
  if (need > 0) api.memory.grow(Math.ceil(need / 65536));
  assert.ok(api.memory.buffer.byteLength <= 44 * 1048576);
  const challenge = Buffer.from(vector.challenge, 'hex');
  new Uint8Array(api.memory.buffer, api.challengePtr(), 32).set(challenge);
  if (vector.trials === 2) assert.equal(api.solve(...args, 1), 3);
  assert.equal(api.solve(...args, 64), 0);
  assert.equal(api.verify(...args), 1);
  assert.equal(api.verify(148, 20, difficulty === 35 ? 34 : 35), 0);
  const proof = new Uint8Array(api.memory.buffer, api.proofPtr(), 72).slice();
  assert.equal(Buffer.from(proof).readUInt32LE(38), vector.trials - 1);
  // scalar and simd can find different matches first
  const expected = scalar && vector.scalarProof ? vector.scalarProof : vector.proof;
  assert.equal(Buffer.from(proof).toString('hex'), expected);
  return verify({ algorithm: 'O160', width: 20, difficulty, challenge }, proof);
}

if (!isMainThread) {
  assist(workerData, () => parentPort.postMessage('ready'));
} else {
  const vectors = JSON.parse(readFileSync(new URL('vectors.json', import.meta.url)));
  const difficulty = JSON.parse(readFileSync(new URL('difficulty.json', import.meta.url)));
  const load = (name) =>
    new WebAssembly.Module(
      readFileSync(new URL('../zig-out/web/' + name + '.wasm', import.meta.url)),
    );
  for (const n of [2, 3, 4]) {
    const pool = await team(load('orbit2'), n, (data, ready, error) => {
      const worker = new Worker(new URL(import.meta.url), { workerData: data });
      worker.once('message', ready);
      worker.once('error', error);
      return worker;
    });
    try {
      for (const v of vectors) assert.equal(await exercise(pool.api, v), true);
      assert.equal(await exercise(pool.api, difficulty[0]), true);
      assert.equal(await exercise(pool.api, difficulty.at(-1)), true);
    } finally {
      pool.close();
    }
  }
  for (const name of ['orbit2-simd', 'orbit2-scalar']) {
    const api = new WebAssembly.Instance(load(name)).exports;
    for (const v of [...vectors, ...difficulty]) assert.equal(await exercise(api, v, name === 'orbit2-scalar'), true);
  }
  console.log('Verified scalar, SIMD and shared WASM proofs.');
}
