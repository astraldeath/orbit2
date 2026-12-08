// Six 20-bit indices fit in 15 bytes
export const tags = Object.freeze({ O160: 148 });

export function checkPuzzle(p) {
  if (
    p.algorithm !== 'O160' ||
    p.width !== 20 ||
    p.extra !== 0 ||
    !(p.challenge instanceof Uint8Array) ||
    p.challenge.length !== 32
  ) {
    throw new RangeError('Invalid Orbit2 parameters');
  }
}

function u32(n) {
  return Uint8Array.of(n, n >>> 8, n >>> 16, n >>> 24);
}
// Each pair takes five bytes in little-endian order
function unpack(witness) {
  const indices = [];
  for (let i = 0; i < 15; i += 5) {
    indices.push(
      witness[i] | (witness[i + 1] << 8) | ((witness[i + 2] & 15) << 16),
      (witness[i + 2] >>> 4) | (witness[i + 3] << 4) | (witness[i + 4] << 12),
    );
  }
  return indices;
}
function lane(d, i) {
  const j = 5 * i;
  const low = new DataView(d.buffer, d.byteOffset + j, 4).getUint32(0, true);
  const high = d[j + 4] | (((d[30] >>> i) & 1) << 8);
  return { low, high };
}
async function hash(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(bytes)));
}
function product(a, b, degree) {
  const poly = [0x1002b, 0x20009, 0x40009, 0x80027, 0x100009, 0x200005][degree - 16];
  let result = 0;
  while (b) {
    if (b & 1) result ^= a;
    b >>>= 1;
    a <<= 1;
    if (a & (1 << degree)) a ^= poly;
  }
  return result;
}

export async function verify(p, bytes) {
  checkPuzzle(p);
  if (!(bytes instanceof Uint8Array) || bytes.length !== 72) return false;
  const proof = new Uint8Array(bytes);
  const { algorithm, width, extra } = p;
  const header = Uint8Array.of(67, 80, 87, tags[algorithm], width, extra, ...p.challenge);
  if (!header.every((v, i) => proof[i] === v)) return false;
  const witnesses = [proof.subarray(42, 57), proof.subarray(57, 72)];
  const pairs = witnesses.map(unpack);
  const limit = 3 * 2 ** (width - 2);
  if (pairs.some((indices) => indices.some((i) => i >= limit))) return false;

  const prefix = new Uint8Array(36);
  prefix.set(await hash(header));
  prefix.set(proof.subarray(38, 42), 32);
  function digest(domain, payload) {
    const message = new Uint8Array(37 + payload.length);
    message.set(prefix);
    message[36] = domain;
    message.set(payload, 37);
    return hash(message);
  }
  // Check the first pair before hashing the other ten indices
  // Reuse both hashes for the A key
  const first = await Promise.all([0, 1].map((i) => digest(0, u32(pairs[0][i]))));
  const primary = (1 << (width - 1)) - 1;
  if ((lane(first[0], 0).low ^ lane(first[1], 1).low) & primary) return false;
  const sides = await Promise.all(
    pairs.map((indices, side) =>
      Promise.all(
        indices.map((index, i) => (side === 0 && i < 2 ? first[i] : digest(side, u32(index)))),
      ),
    ),
  );
  const keys = [[], []];
  for (const side of [0, 1]) {
    const indices = pairs[side];
    for (const color of [0, 1, 2]) {
      const x = width - 1 + Number(color === 2);
      const y = width + Number(color === 2);
      const i = color * 2;
      const a = lane(sides[side][i], i);
      const b = lane(sides[side][i + 1], i + 1);
      const low = a.low ^ b.low;
      if (low & ((1 << x) - 1)) return false;
      // The second field spans two 32-bit words
      const diff = (low >>> x) | ((a.high ^ b.high) << (32 - x));
      keys[side].push((diff & ((1 << y) - 1)) ^ product(indices[i], indices[i + 1], y));
    }
    if (keys[side][0] !== keys[side][1]) return false;
  }
  {
    const targets = await Promise.all(
      witnesses.map((w, side) =>
        digest(4 + side, Uint8Array.of(...w.subarray(0, 10), ...u32(keys[side][0]))),
      ),
    );
    for (const side of [0, 1]) {
      const d = targets[side];
      let target = (d[0] | (d[1] << 8) | (d[2] << 16)) & ((1 << (width + 1)) - 1);
      target ^= orbit(d, 160, keys[side][0]);
      if (keys[side][2] !== target) return false;
    }
  }
  const [left, right] = await Promise.all(witnesses.map((w, side) => digest(2 + side, w)));
  const bits = 2 * width + extra - 5;
  const whole = bits >>> 3;
  for (let i = 0; i < whole; i++) if (left[i] !== right[i]) return false;
  return ((left[whole] ^ right[whole]) & ((1 << (bits & 7)) - 1)) === 0;
}

function orbit(d, rounds, key) {
  const dv = new DataView(d.buffer, d.byteOffset, 8);
  const seed = (dv.getBigUint64(0, true) >> 21n) * 0xd1b54a32d192ed03n;
  const scratch = new DataView(new ArrayBuffer(8));
  let folded = 0;
  for (let i = 0n; i < 16n; i++) {
    const offset =
      rounds === 160
        ? BigInt(key) * (i % 2n === 0n ? 0x94d049bb133111ebn : 0xbf58476d1ce4e5b9n)
        : 0n;
    const word = (seed + i * 0x9e3779b97f4a7c15n + offset) & 0xfffffffffffffn;
    let x = 1 + Number(word) / 4503599627370496;
    for (let j = 0; j < rounds; j++) x = x * x - 2;
    scratch.setFloat64(0, x, true);
    folded ^= scratch.getUint32(0, true);
  }
  return folded & 2097151;
}
