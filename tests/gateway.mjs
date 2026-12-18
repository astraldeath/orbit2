import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';
import { handle } from '../example/gateway.mjs';
import vectors from './vectors.json' with { type: 'json' };

async function setup(t) {
  const server = createServer(handle).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const url = 'http://127.0.0.1:' + server.address().port + '/pow/';
  return (route, body) => fetch(url + route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body,
  });
}

test('only one submission counts and a retry finds its receipt', async (t) => {
  const post = await setup(t);
  const id = Buffer.alloc(16, 1);
  const proof = Buffer.from(vectors[0].proof, 'hex');
  const challenge = Buffer.from(vectors[0].challenge, 'hex');
  t.mock.method(crypto, 'randomBytes', () => challenge);

  assert.equal((await post('status', id)).status, 404);
  for (let i = 0; i < 2; i++) {
    const response = await post('challenge', id);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), challenge);
  }
  assert.equal((await post('status', id)).status, 202);
  assert.equal((await post('complete', id)).status, 400);
  const invalid = Buffer.concat([id, proof]);
  invalid[87] ^= 1;
  assert.equal((await post('complete', invalid)).status, 403);

  const body = Buffer.concat([id, proof]);
  const replies = await Promise.all([post('complete', body), post('complete', body)]);
  assert.deepEqual(replies.map((r) => r.status).sort(), [204, 409]);
  assert.equal((await post('status', id)).status, 204);
  assert.equal((await post('challenge', id)).status, 204);
});

test('an expired challenge cannot be used', async (t) => {
  const post = await setup(t);
  const id = Buffer.alloc(16, 2);
  const proof = Buffer.from(vectors[0].proof, 'hex');
  t.mock.method(crypto, 'randomBytes', () => proof.subarray(6, 38));
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
  assert.equal((await post('challenge', id)).status, 200);
  Date.now.mock.mockImplementation(() => now + 120_000);
  assert.equal((await post('complete', Buffer.concat([id, proof]))).status, 403);
  assert.equal((await post('status', id)).status, 404);
});
