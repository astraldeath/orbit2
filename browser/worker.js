import { browserTeam } from './team.mjs';
import { tags, verify, checkPuzzle } from './verify.js';

let active;
let simdUnavailable = false;
let parallelUnavailable = null;
class MissingModule extends Error {}
async function load(engine, workers = 1) {
  const response = await fetch(
    workers > 1
      ? './orbit2.wasm'
      : engine === 'SIMD'
        ? './orbit2-simd.wasm'
        : './orbit2-scalar.wasm',
  );
  if (response.status === 404 || response.status === 410)
    throw new MissingModule('Missing WASM (' + response.status + ')');
  if (!response.ok) throw new Error('Could not load WASM (' + response.status + ')');
  const bytes = await response.arrayBuffer();
  const [digest, module] = await Promise.all([
    crypto.subtle.digest('SHA-256', bytes),
    WebAssembly.compile(bytes),
  ]);
  const wasmSha256 = Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
  if (workers > 1) {
    const pool = await browserTeam(module, workers);
    return { engine, wasmSha256, api: pool.api, close: pool.close };
  }
  const instance = await WebAssembly.instantiate(module);
  return { engine, wasmSha256, api: instance.exports };
}

function reserve(m, args) {
  const workspaceBytes = m.workspaceSize(...args);
  if (workspaceBytes !== 42467328 || m.workspacePtr() + workspaceBytes > 44 * 1048576)
    throw new Error('Unsupported parameters');
  const needed = m.workspacePtr() + workspaceBytes - m.memory.buffer.byteLength;
  if (needed > 0) m.memory.grow(Math.ceil(needed / 65536));
  return workspaceBytes;
}

self.onmessage = async ({ data: p }) => {
  try {
    const started = performance.now();
    checkPuzzle(p);
    if (
      !Number.isInteger(p.workers) ||
      p.workers < 1 ||
      p.workers > 4 ||
      !Number.isInteger(p.trialLimit) ||
      p.trialLimit < 1 ||
      p.trialLimit > 64
    )
      throw new RangeError('Invalid solve limits');
    let workers = p.automatic && parallelUnavailable ? 1 : p.workers;
    const engine =
      workers > 1 ? 'SIMD x ' + workers : p.scalar || simdUnavailable ? 'Scalar' : 'SIMD';
    const warm = active?.engine === engine;
    const args = [tags[p.algorithm], p.width, p.extra];
    let workspaceBytes;
    if (!warm) {
      active?.close?.();
      active = undefined;
      if (workers > 1) {
        try {
          active = await load(engine, workers);
          workspaceBytes = reserve(active.api, args);
          parallelUnavailable = null;
        } catch (e) {
          const stage = active ? 'workspace' : 'startup';
          active?.close?.();
          active = undefined;
          if (!p.automatic) throw e;
          // retry only during setup so we never reset the trial count
          parallelUnavailable = stage;
          workers = 1;
        }
      }
      if (workers === 1) {
        const serial = p.scalar || simdUnavailable ? 'Scalar' : 'SIMD';
        try {
          active = await load(serial);
        } catch (e) {
          if (
            serial !== 'SIMD' ||
            !(e instanceof WebAssembly.CompileError || e instanceof MissingModule)
          )
            throw e;
          active = await load('Scalar');
          simdUnavailable = true;
        }
      }
    }
    const m = active.api;
    workspaceBytes ??= reserve(m, args);
    new Uint8Array(m.memory.buffer, m.challengePtr(), 32).set(p.challenge);
    const ready = performance.now();
    const status = m.solve(...args, p.trialLimit);
    const solved = performance.now();
    if (status)
      throw new Error(
        [
          '',
          'Invalid puzzle',
          'Insufficient workspace',
          'Trial limit reached',
          'Solver capacity exceeded',
        ][status] ?? 'Solve failed',
      );
    const proof = new Uint8Array(m.memory.buffer, m.proofPtr(), 72).slice();
    if (!(await verify(p, proof))) throw new Error('Independent verification failed');
    const verified = performance.now();
    self.postMessage({
      proof,
      capacityRetries: m.reuseFallbacks(),
      trials: new DataView(proof.buffer).getUint32(38, true) + 1,
      workers,
      parallelFallback: workers !== p.workers,
      parallelFailureStage: workers !== p.workers ? parallelUnavailable : null,
      simdFallback: !p.scalar && active.engine === 'Scalar',
      warm,
      engine: active.engine,
      wasmSha256: active.wasmSha256,
      workspaceBytes,
      memoryBytes: m.memory.buffer.byteLength,
      startupMs: ready - started,
      solveMs: solved - ready,
      verifyMs: verified - solved,
    });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
