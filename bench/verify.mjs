import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { cpus } from 'node:os';
import { verify } from 'orbit2-pow/server';
import { verify as javascript } from 'orbit2-pow/verify';

const exe = fileURLToPath(
  new URL(
    '../zig-out/bin/verify-bench' + (process.platform === 'win32' ? '.exe' : ''),
    import.meta.url,
  ),
);
const file = process.argv[2] ?? new URL('../tests/vectors.json', import.meta.url);
const rows = JSON.parse(readFileSync(file));
if (!rows.length || rows.length > 128) throw new Error('Expected 1 to 128 proof vectors');
const samples = rows.map((row) => {
  const challenge = Buffer.from(row.challenge, 'hex');
  const proof = Buffer.from(row.proof, 'hex');
  if (challenge.length !== 32 || proof.length !== 72) throw new Error('Bad vector length');
  return { challenge, proof, algorithm: 'O160', width: 20, difficulty: row.difficulty ?? 35 };
});

function native(inputs, rounds, expected) {
  const args = inputs.map(({ challenge, proof, difficulty }) =>
    Buffer.concat([challenge, proof, Buffer.of(difficulty)]).toString('hex'),
  );
  const run = spawnSync(exe, [String(rounds), String(Number(expected)), ...args], {
    encoding: 'utf8',
  });
  if (run.error) throw run.error;
  if (run.status !== 0 || !(Number(run.stderr) > 0))
    throw new Error(run.stderr || 'Native verifier failed');
  return Number(run.stderr);
}

function wasm(inputs, rounds, expected) {
  const start = process.hrtime.bigint();
  for (let i = 0; i < rounds; i++) {
    for (const p of inputs)
      if (verify(p.challenge, p.proof, p.difficulty) !== expected) throw new Error('WASM mismatch');
  }
  return Number(process.hrtime.bigint() - start);
}

async function js(inputs, rounds, expected) {
  const start = process.hrtime.bigint();
  for (let i = 0; i < rounds; i++) {
    for (const p of inputs)
      if ((await javascript(p, p.proof)) !== expected) throw new Error('JS mismatch');
  }
  return Number(process.hrtime.bigint() - start);
}

const results = {
  node: process.version,
  cpu: cpus()[0].model,
  proofs: samples.length,
  unit: 'ns/check',
  cases: {},
};
for (const expected of [true, false]) {
  const inputs = samples.map((p) => {
    const proof = Buffer.from(p.proof);
    if (!expected) proof[67] ^= 1;
    return { ...p, proof };
  });
  const stats = {};
  for (const fn of [native, wasm, js]) {
    await fn(inputs, Math.ceil(1024 / inputs.length), expected);
    stats[fn.name] = { rounds: Math.ceil((fn === js ? 1024 : 16384) / inputs.length), samples: [] };
  }
  for (let i = 0; i < 9; i++) {
    for (let j = 0; j < 3; j++) {
      const fn = [native, wasm, js][(i + j) % 3];
      const entry = stats[fn.name];
      entry.samples.push(
        (await fn(inputs, entry.rounds, expected)) / (entry.rounds * inputs.length),
      );
    }
  }
  for (const entry of Object.values(stats))
    entry.median = entry.samples.toSorted((a, b) => a - b)[4];
  results.cases[expected ? 'valid' : 'changedWitness'] = stats;
}
console.log(JSON.stringify(results, null, 2));
