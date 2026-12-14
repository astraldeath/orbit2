import { checkPuzzle } from './verify.js';
export { verify } from './verify.js';

// Stopping the worker interrupts a running WASM call
export class Client {
  #idle;
  #idleMs;
  constructor({ idleMs = 15000 } = {}) {
    if (!Number.isInteger(idleMs) || idleMs < 0 || idleMs > 60000)
      throw new RangeError('Invalid idle time');
    this.#idleMs = idleMs;
  }
  worker;
  cancel;

  dispose() {
    clearTimeout(this.#idle);
    this.cancel?.();
    this.worker?.terminate();
    this.worker = undefined;
  }

  async solve(opts) {
    opts = { algorithm: 'O160', width: 20, extra: 0, ...opts };
    checkPuzzle(opts);
    if (this.cancel) throw new Error('Worker already busy');
    const {
      signal,
      timeoutMs = 60000,
      trialLimit = 64,
      algorithm,
      width,
      extra,
      scalar = false,
    } = opts;
    if (signal != null && !(signal instanceof AbortSignal))
      throw new TypeError('Expected AbortSignal');
    if (!globalThis.crypto?.subtle) throw new Error('Orbit2 requires a secure browser context');
    const requested = opts.workers ?? 'auto';
    const parallel =
      typeof SharedArrayBuffer === 'function' && !scalar && globalThis.crossOriginIsolated;
    const cores = globalThis.navigator?.hardwareConcurrency;
    const workers =
      requested === 'auto'
        ? parallel && Number.isInteger(cores) && cores >= 3
          ? Math.min(4, cores)
          : 1
        : requested;
    if (!Number.isInteger(workers) || workers < 1 || workers > 4)
      throw new RangeError('Choose one to four workers');
    if (workers > 1 && !parallel)
      throw new Error('Parallel solves require SIMD and cross-origin isolation');
    if (
      !Number.isInteger(timeoutMs) ||
      timeoutMs <= 0 ||
      timeoutMs > 60000 ||
      !Number.isInteger(trialLimit) ||
      trialLimit < 1 ||
      trialLimit > 64
    ) {
      throw new RangeError('Invalid timeout or trial limit');
    }
    if (signal?.aborted) throw signal.reason;
    clearTimeout(this.#idle);
    const start = performance.now();
    const worker = (this.worker ??= new Worker(new URL('./worker.js', import.meta.url), {
      type: 'module',
    }));
    return new Promise((resolve, reject) => {
      const clean = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        worker.onmessage = worker.onerror = worker.onmessageerror = null;
        this.cancel = undefined;
      };
      const fail = (error) => {
        clean();
        worker.terminate();
        this.worker = undefined;
        reject(error);
      };
      const abort = () => fail(signal?.reason ?? new DOMException('Solve cancelled', 'AbortError'));
      const timeout = () => fail(new DOMException('Solve timed out', 'TimeoutError'));
      const remaining = timeoutMs - (performance.now() - start);
      const timer = setTimeout(timeout, Math.max(0, Math.ceil(remaining)));
      if (remaining <= 0) return timeout();
      this.cancel = abort;
      signal?.addEventListener('abort', abort, { once: true });
      worker.onerror = (e) => fail(new Error(e.message || 'Worker failed to load'));
      worker.onmessageerror = () => fail(new Error('Worker message failed'));
      worker.onmessage = ({ data }) => {
        // A queued reply can arrive after the deadline but before the timer runs
        const totalMs = performance.now() - start;
        if (totalMs >= timeoutMs) return timeout();
        if (data.error) return fail(new Error(data.error));
        clean();
        if (!this.#idleMs) this.dispose();
        else this.#idle = setTimeout(() => this.dispose(), this.#idleMs);
        resolve({ ...data, selectedWorkers: workers, totalMs });
      };
      try {
        worker.postMessage({
          algorithm,
          width,
          extra,
          challenge: new Uint8Array(opts.challenge),
          trialLimit,
          scalar,
          workers,
          automatic: requested === 'auto',
        });
      } catch (e) {
        fail(e);
      }
    });
  }
}
export const Orbit2 = new Client();
