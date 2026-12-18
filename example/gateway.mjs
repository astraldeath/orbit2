import crypto from 'node:crypto';
import { buffer } from 'node:stream/consumers';
import { verify } from 'orbit2-pow/server';

const operations = new Map();
let counter = 0;

export async function handle(req, res, difficulty = 35) {
  const route = req.url;
  const reply = (status) => res.writeHead(status).end();

  if (!['/pow/challenge', '/pow/complete', '/pow/status'].includes(route)) return reply(404);
  if (req.method !== 'POST') return reply(405);
  if (req.headers['content-type'] !== 'application/octet-stream') return reply(415);

  // the client sends a 16-byte operation id followed by an optional proof
  const size = route === '/pow/complete' ? 88 : 16;
  if (req.headers['content-length'] !== String(size)) return reply(400);
  const body = await buffer(req);
  const id = body.toString('hex', 0, 16);

  const now = Date.now();
  for (const [key, entry] of operations) {
    if (entry.expires <= now) operations.delete(key);
  }

  const entry = operations.get(id);
  if (entry?.done) return reply(route === '/pow/complete' ? 409 : 204);
  if (route === '/pow/status') return reply(entry ? 202 : 404);

  if (route === '/pow/challenge') {
    if (!entry && operations.size >= 1024) return reply(429);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Orbit2-Difficulty', String(difficulty));
    // leave enough time for the client's 75-second request timeout
    if (entry && entry.difficulty === difficulty && entry.expires - now >= 75_000) return res.end(entry.challenge);

    const challenge = crypto.randomBytes(32);
    operations.set(id, { challenge, difficulty, expires: now + 120_000 });
    return res.end(challenge);
  }

  const proof = body.subarray(16);
  // bytes 38 through 41 hold the zero-based trial number
  if (!entry || proof.readUInt32LE(38) >= 64) return reply(403);
  if (!verify(entry.challenge, proof, entry.difficulty)) return reply(403);

  // keep the receipt so a retry can't increment the counter twice
  operations.set(id, { done: true, expires: now + 86_400_000 });
  counter++;
  console.log('Counter:', counter);
  reply(204);
}
