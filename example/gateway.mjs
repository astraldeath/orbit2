import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const header = Buffer.from('435057941400', 'hex');
const sizes = new Map([
  ['/pow/challenge', 16],
  ['/pow/status', 16],
  ['/pow/complete', 88],
]);

class Reject extends Error {
  constructor(status) {
    super();
    this.status = status;
  }
}

export class Denied extends Reject {
  constructor() {
    super(403);
  }
}

function digest(...parts) {
  const hash = createHash('sha256').update('O160/operations/1');
  const length = Buffer.alloc(4);
  for (const part of parts) {
    length.writeUInt32BE(part.length);
    hash.update(length).update(part);
  }
  return hash.digest();
}

export function gateway({
  db,
  origin,
  authorize,
  apply,
  verify,
  clock = () => Date.now() / 1000,
  capacity = 1024,
  requests = 96,
  issues = 24,
  principals = 4096,
  receipts = 65536,
  retention = 86400,
  concurrency = 8,
}) {
  const url = new URL(origin);
  if (
    url.origin !== origin ||
    !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === '127.0.0.1'))
  ) {
    throw new TypeError('Expected an HTTPS or loopback origin');
  }
  const limits = [capacity, requests, issues, principals, receipts, retention, concurrency];
  if (retention < 600 || limits.some((n) => !Number.isSafeInteger(n) || n < 1)) {
    throw new RangeError('Invalid gateway limits');
  }
  if (
    !(db instanceof DatabaseSync) ||
    [authorize, apply, verify, clock].some((fn) => typeof fn !== 'function')
  ) {
    throw new TypeError('Expected a database and callbacks');
  }
  if ([apply, verify, clock].some((fn) => fn.constructor.name === 'AsyncFunction')) {
    throw new TypeError('Expected synchronous apply, verify and clock');
  }

  db.exec(`
    PRAGMA busy_timeout = 250;
    CREATE TABLE IF NOT EXISTS pending (
      challenge BLOB PRIMARY KEY, binding BLOB NOT NULL, expires REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS expiry ON pending(expires);
    CREATE INDEX IF NOT EXISTS pending_binding ON pending(binding);
    CREATE TABLE IF NOT EXISTS o160_rates (
      principal BLOB PRIMARY KEY, until INTEGER NOT NULL,
      calls INTEGER NOT NULL, issues INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS o160_rate_expiry ON o160_rates(until);
    CREATE TABLE IF NOT EXISTS o160_operations (
      id BLOB PRIMARY KEY, action BLOB NOT NULL,
      until INTEGER NOT NULL, done INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS o160_expiry ON o160_operations(until);
    CREATE TABLE IF NOT EXISTS o160_control (
      id INTEGER PRIMARY KEY, paused INTEGER NOT NULL);
    INSERT OR IGNORE INTO o160_control VALUES (1,0);
  `);

  const statements = new Map();
  function sql(query) {
    if (!statements.has(query)) statements.set(query, db.prepare(query));
    return statements.get(query);
  }

  function write(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn(clock());
      db.exec('COMMIT');
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }

  function active() {
    if (sql('SELECT paused FROM o160_control WHERE id=1').get()?.paused !== 0) {
      throw new Reject(503);
    }
  }

  // invalid proofs count toward the limit too
  function charge(principal, issue) {
    write((now) => {
      sql('DELETE FROM o160_rates WHERE until<=?').run(now);
      const row = sql('SELECT calls,issues FROM o160_rates WHERE principal=?').get(principal);
      if (!row) {
        if (sql('SELECT count(*) AS n FROM o160_rates').get().n >= principals)
          throw new Reject(503);
        sql('INSERT INTO o160_rates VALUES (?,?,1,?)').run(principal, now + 60, issue);
      } else {
        if (row.calls >= requests || (issue && row.issues >= issues)) throw new Reject(429);
        sql('UPDATE o160_rates SET calls=calls+1,issues=issues+? WHERE principal=?').run(
          issue,
          principal,
        );
      }
    });
  }

  function process(route, scope, key, proof) {
    const principal = digest(scope.principal);
    const op = digest(principal, key);
    const action = digest(scope.action);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(scope.session.length);
    const binding = createHash('sha256')
      .update(length)
      .update(scope.session)
      .update(digest(op, action))
      .digest();

    function lookup(now) {
      const record = sql('SELECT action,done FROM o160_operations WHERE id=? AND until>?').get(
        op,
        now,
      );
      if (record && !action.equals(record.action)) throw new Reject(409);
      return record;
    }

    charge(principal, Number(route === '/pow/challenge'));
    if (route === '/pow/status') {
      const record = lookup(clock());
      if (!record) return 404;
      return record.done ? 204 : 202;
    }

    if (route === '/pow/challenge') {
      return write((now) => {
        const record = lookup(now);
        active();
        if (record?.done) return 204;
        sql('DELETE FROM pending WHERE expires<=?').run(now);
        sql('DELETE FROM o160_operations WHERE until<=?').run(now);
        if (record) {
          sql('UPDATE o160_operations SET until=? WHERE id=?').run(now + 600, op);
        } else {
          if (sql('SELECT count(*) AS n FROM o160_operations').get().n >= receipts) {
            throw new Reject(503);
          }
          sql('INSERT INTO o160_operations VALUES (?,?,?,0)').run(op, action, now + 600);
        }
        const row = sql('SELECT challenge,expires FROM pending WHERE binding=?').get(binding);
        if (row && row.expires - now >= 75) return row.challenge;
        if (row) sql('DELETE FROM pending WHERE binding=?').run(binding);
        if (sql('SELECT count(*) AS n FROM pending').get().n >= capacity) throw new Reject(503);
        const nonce = randomBytes(32);
        sql('INSERT INTO pending VALUES (?,?,?)').run(nonce, binding, now + 120);
        return nonce;
      });
    }

    const now = clock();
    const record = lookup(now);
    active();
    if (record?.done) throw new Reject(409);
    if (!record || !proof.subarray(0, 6).equals(header) || proof.readUInt32LE(38) >= 64) {
      throw new Denied();
    }
    const nonce = proof.subarray(6, 38);
    const match = ' WHERE challenge=? AND binding=? AND expires>?';
    if (!sql('SELECT 1 FROM pending' + match).get(nonce, binding, now)) throw new Denied();
    if (verify(nonce, proof) !== true) throw new Denied();

    // recheck expiry and the pause flag while holding the write lock
    return write((time) => {
      active();
      if (sql('DELETE FROM pending' + match).run(nonce, binding, time).changes !== 1) {
        throw new Denied();
      }
      const changed = sql(`UPDATE o160_operations SET done=1,until=?
        WHERE id=? AND action=? AND done=0 AND until>?`).run(time + retention, op, action, time);
      if (changed.changes !== 1) throw new Reject(409);
      const result = apply(db, scope, key);
      if (result === false) throw new Denied();
      if (typeof result?.then === 'function') throw new TypeError('Expected synchronous apply');
      return 204;
    });
  }

  async function request(req) {
    const size = sizes.get(req.url);
    if (!size) throw new Reject(404);
    if (req.method !== 'POST') throw new Reject(405);
    if (req.headers.origin !== origin) throw new Denied();
    if (req.headers['content-type'] !== 'application/octet-stream') throw new Reject(415);
    if (req.headers['content-length'] !== String(size) || req.headers['transfer-encoding']) {
      throw new Reject(400);
    }
    const scope = await authorize(req);
    if (
      !scope ||
      [scope.principal, scope.session, scope.action].some(
        (v) => !Buffer.isBuffer(v) || v.length < 1 || v.length > 1024,
      )
    )
      throw new Denied();
    const body = Buffer.alloc(size);
    let offset = 0;
    for await (const chunk of req) {
      if (offset + chunk.length > size) throw new Reject(400);
      offset += chunk.copy(body, offset);
    }
    if (offset !== size) throw new Reject(400);
    return process(req.url, scope, body.subarray(0, 16), body.subarray(16));
  }

  let busy = 0;
  async function handler(req, res) {
    let status = 503;
    let body;
    if (busy < concurrency) {
      busy++;
      try {
        const result = await request(req);
        if (typeof result === 'number') status = result;
        else {
          status = 200;
          body = result;
        }
      } catch (error) {
        if (error instanceof Reject) status = error.status;
        else if (error.code !== 'ERR_SQLITE_ERROR') status = 500;
      } finally {
        busy--;
      }
    }
    if (!req.complete) req.resume();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (status !== 204) {
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Length', body?.length ?? 0);
    }
    if (status === 405) res.setHeader('Allow', 'POST');
    if (status === 429 || status === 503) res.setHeader('Retry-After', status === 429 ? 60 : 1);
    res.writeHead(status);
    res.end(body);
  }
  handler.pause = (enabled = true) => {
    sql('UPDATE o160_control SET paused=? WHERE id=1').run(Number(Boolean(enabled)));
  };
  return handler;
}
