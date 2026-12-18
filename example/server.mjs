import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { verify } from 'orbit2-pow/server';
import { gateway } from './gateway.mjs';

const db = new DatabaseSync(new URL('../zig-out/pilot.sqlite', import.meta.url));
db.exec(`
  CREATE TABLE IF NOT EXISTS pilot_counter(id INTEGER PRIMARY KEY, total INTEGER NOT NULL);
  INSERT OR IGNORE INTO pilot_counter VALUES (1,0);
  CREATE TABLE IF NOT EXISTS pilot_actions(operation BLOB PRIMARY KEY);
`);

const assets = new Map();
function asset(route, path, type) {
  assets.set(route, { body: readFileSync(new URL(path, import.meta.url)), type });
}
asset('/', 'pilot.html', 'text/html; charset=utf-8');
asset('/pilot.mjs', 'pilot.mjs', 'text/javascript');
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
for (const file of pkg.files) {
  if (!file.startsWith('zig-out/web/')) continue;
  asset(
    '/' + file.slice('zig-out/web/'.length),
    '../' + file,
    file.endsWith('.wasm') ? 'application/wasm' : 'text/javascript',
  );
}

// all tabs share one test account
const session = randomBytes(32).toString('hex');
const cookie = 'o160pilot=' + session;
const scope = {
  principal: Buffer.from('local-fixture'),
  session: Buffer.from(session),
  action: Buffer.from('increment-pilot-counter/v1'),
};
const port = Number(process.env.PORT ?? 8097);
const host = '127.0.0.1:' + port;
const origin = 'http://' + host;
const handle = gateway({
  db,
  origin,
  verify,
  authorize(req) {
    return req.headers.cookie?.split(/;\s*/).includes(cookie) ? scope : null;
  },
  apply(db, current, key) {
    if (current !== scope) return false;
    if (db.prepare('INSERT OR IGNORE INTO pilot_actions VALUES (?)').run(key).changes) {
      if (db.prepare('UPDATE pilot_counter SET total=total+1 WHERE id=1').run().changes !== 1)
        throw new Error('Missing counter');
    }
  },
});

createServer({ requestTimeout: 15000, headersTimeout: 10000 }, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.headers.host !== host) return res.writeHead(403).end();
  if (req.url.startsWith('/pow/')) return handle(req, res);
  const file = assets.get(req.url);
  if (req.method !== 'GET' || !file) return res.writeHead(404).end();
  if (req.url === '/')
    res.setHeader('Set-Cookie', cookie + '; HttpOnly; SameSite=Strict; Path=/pow/');
  res.writeHead(200, {
    'Content-Type': file.type,
    'Content-Length': file.body.length,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
  });
  res.end(file.body);
}).listen(port, '127.0.0.1', () => console.log('Open ' + origin + '/'));
