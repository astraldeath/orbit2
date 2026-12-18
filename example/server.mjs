import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { handle } from './gateway.mjs';

const difficulty = Number(process.env.ORBIT2_DIFFICULTY ?? 35);
if (!Number.isInteger(difficulty) || difficulty < 32 || difficulty > 40) {
  throw new RangeError('ORBIT2_DIFFICULTY must be an integer from 32 to 40');
}
const port = Number(process.env.PORT ?? 8097);
const host = '127.0.0.1:' + port;
const origin = 'http://' + host;
const cookie = 'orbit2=' + randomBytes(32).toString('hex');

const assets = new Map();
function asset(route, path, type) {
  assets.set(route, { body: readFileSync(new URL(path, import.meta.url)), type });
}

asset('/', 'pilot.html', 'text/html; charset=utf-8');
asset('/pilot.mjs', 'pilot.mjs', 'text/javascript');

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
for (const file of pkg.files) {
  if (!file.startsWith('zig-out/web/')) continue;
  const type = file.endsWith('.wasm') ? 'application/wasm' : 'text/javascript';
  asset(file.slice('zig-out/web'.length), '../' + file, type);
}

createServer({ requestTimeout: 15000 }, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.headers.host !== host) return res.writeHead(403).end();

  if (req.url.startsWith('/pow/')) {
    const cookies = req.headers.cookie?.split(/;\s*/);
    if (req.headers.origin !== origin || !cookies?.includes(cookie)) return res.writeHead(403).end();
    return handle(req, res, difficulty).catch(() => res.writeHead(500).end());
  }

  const file = assets.get(req.url);
  if (req.method !== 'GET' || !file) return res.writeHead(404).end();
  if (req.url === '/') res.setHeader('Set-Cookie', cookie + '; HttpOnly; SameSite=Strict; Path=/pow/');
  res.writeHead(200, {
    'Content-Type': file.type,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
  });
  res.end(file.body);
}).listen(port, '127.0.0.1', () => console.log('Open ' + origin + '/'));
