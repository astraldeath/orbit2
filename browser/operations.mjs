import { Client } from './orbit2.js';

export function operationId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
}

function encode(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id))
    throw new TypeError('Invalid operation ID');
  return Uint8Array.from(id.match(/../g), (v) => parseInt(v, 16));
}

export class Operations {
  #client = new Client();
  #base;
  #active;
  constructor(path) {
    this.#base = new URL(path, location.href);
    if (
      this.#base.origin !== location.origin ||
      !this.#base.pathname.endsWith('/') ||
      this.#base.search ||
      this.#base.hash ||
      this.#base.username ||
      this.#base.password
    )
      throw new TypeError('Expected a same-origin directory URL');
  }
  dispose() {
    this.#active?.abort();
    this.#client.dispose();
  }
  async #post(route, body, signal) {
    return fetch(new URL(route, this.#base), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal,
    });
  }
  async status(id, { signal } = {}) {
    const controller = new AbortController();
    const cancel = () => controller.abort();
    signal?.throwIfAborted();
    signal?.addEventListener('abort', cancel, { once: true });
    const timer = setTimeout(cancel, 10000);
    try {
      const r = await this.#post('status', encode(id), controller.signal);
      if (r.status === 204) return 'committed';
      if (r.status === 202) return 'pending';
      if (r.status === 404) return 'unknown';
      throw new Error('Status unavailable (' + r.status + ')');
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
    }
  }
  async submit(id, { signal } = {}) {
    if (this.#active) throw new Error('Operation already active');
    const key = encode(id);
    signal?.throwIfAborted();
    const controller = new AbortController();
    const cancel = () => controller.abort();
    signal?.addEventListener('abort', cancel, { once: true });
    this.#active = controller;
    const timer = setTimeout(cancel, 75000);
    try {
      return await this.#submit(id, key, controller.signal);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      this.#active = undefined;
    }
  }
  async #submit(id, key, signal) {
    let sent = false;
    try {
      const r = await this.#post('challenge', key, signal);
      if (r.status === 204) return { id, state: 'committed', recovered: true };
      if (r.status !== 200 || r.headers.get('Content-Length') !== '32')
        throw new Error('Challenge unavailable (' + r.status + ')');
      const challenge = new Uint8Array(await r.arrayBuffer());
      const difficulty = Number(r.headers.get('Orbit2-Difficulty') ?? 35);
      const result = await this.#client.solve({ challenge, difficulty, signal });
      signal.throwIfAborted();
      const body = new Uint8Array(88);
      body.set(key);
      body.set(result.proof, 16);
      sent = true;
      const completed = await this.#post('complete', body, signal);
      if (completed.status === 204)
        return {
          id,
          state: 'committed',
          recovered: false,
          warm: result.warm,
          workers: result.workers,
        };
    } catch (error) {
      if (!sent) throw error;
    }
    // the server may have saved the change even if the reply never arrived
    const state = signal.aborted
      ? 'unknown'
      : await this.status(id, { signal }).catch(() => 'unknown');
    return { id, state, recovered: state === 'committed' };
  }
}
