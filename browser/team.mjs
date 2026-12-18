// each worker gets its own 256-kibibyte stack
function instance(module, memory, id, dispatch) {
  const api = new WebAssembly.Instance(module, { env: { memory, dispatch } }).exports;
  if (api.__stack_pointer.value !== 1048576 || api.workspacePtr() < 1048576)
    throw new Error('Unexpected stack layout');
  api.__stack_pointer.value -= id * 262144;
  return api;
}

// publish the task pointer before waking the helpers
// helpers signal completion only after writing their results
export function assist({ module, memory, control, id, size }, ready) {
  try {
    const api = instance(module, memory, id, () => {
      throw new Error('Nested dispatch');
    });
    let epoch = 0;
    ready();
    while (true) {
      Atomics.wait(control, 0, epoch);
      const next = Atomics.load(control, 0);
      if (next === epoch) continue;
      epoch = next;
      api.runTask(Atomics.load(control, 1), id, size);
      Atomics.store(control, 2 + id, epoch);
      Atomics.notify(control, 2 + id);
    }
  } catch (e) {
    Atomics.store(control, 2 + id, -1);
    Atomics.notify(control, 2 + id);
    throw e;
  }
}

export async function team(module, size, spawn) {
  if (!Number.isInteger(size) || size < 1 || size > 4) throw new RangeError('Invalid team size');
  const memory = new WebAssembly.Memory({ shared: true, initial: 17, maximum: 704 });
  const control = new Int32Array(new SharedArrayBuffer(24));
  const workers = [];
  const close = () => workers.forEach((worker) => worker.terminate());
  const api = instance(module, memory, 0, (ptr) => {
    Atomics.store(control, 1, ptr);
    const epoch = Atomics.add(control, 0, 1) + 1;
    Atomics.notify(control, 0);
    api.runTask(ptr, 0, size);
    for (let id = 1; id < size; id++) {
      const slot = 2 + id;
      let seen;
      while ((seen = Atomics.load(control, slot)) !== epoch) {
        if (seen === -1 || Atomics.wait(control, slot, seen, 30000) === 'timed-out')
          throw new Error('Worker failed to complete its range');
      }
    }
    return size;
  });
  try {
    await Promise.all(
      Array.from(
        { length: size - 1 },
        (_, index) =>
          new Promise((resolve, reject) => {
            workers.push(spawn({ module, memory, control, id: index + 1, size }, resolve, reject));
          }),
      ),
    );
    return { api: { ...api, memory }, close };
  } catch (e) {
    close();
    throw e;
  }
}

export function browserTeam(module, size) {
  if (!globalThis.crossOriginIsolated)
    throw new Error('Shared memory requires cross-origin isolation');
  return team(module, size, (data, ready, error) => {
    const w = new Worker(new URL('./helper.mjs', import.meta.url), { type: 'module' });
    w.onmessage = (event) => {
      // stop listening for startup errors once the helper is ready
      w.onerror = null;
      ready(event);
    };
    w.onerror = (event) => {
      event.preventDefault();
      error(new Error(event.message || 'Helper failed'));
    };
    try {
      w.postMessage(data);
    } catch (e) {
      // the pool doesn't own this worker yet
      w.terminate();
      throw e;
    }
    return w;
  });
}
