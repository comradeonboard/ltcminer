/*
 * scrypt (N = 1024, r = 1, p = 1) and Litecoin proof-of-work hashing.
 *
 * Litecoin's block hash is not SHA-256d. It is
 *
 *     scrypt_1024_1_1_256(password = header, salt = header)
 *
 * i.e. scrypt with a 1024-iteration ROMix, block size 1, parallelisation 1,
 * and a 32-byte output, keyed *and* salted with the 80-byte block header.
 *
 * This file contains everything needed to compute that hash in a browser
 * worker: a small SHA-256 core, HMAC-SHA256, PBKDF2-SHA256, and the scrypt
 * ROMix/BlockMix/Salsa20-8 chain. It is plain JavaScript with typed arrays.
 */

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const _W = new Uint32Array(64);
const _tail = new Uint8Array(128);
const _block = new Uint32Array(64);

function shaExpand(W) {
  for (let t = 16; t < 64; t++) {
    const w15 = W[t - 15];
    const w2 = W[t - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
  }
}

function shaCompress(st, W) {
  let a = st[0], b = st[1], c = st[2], d = st[3];
  let e = st[4], f = st[5], g = st[6], h = st[7];
  for (let t = 0; t < 64; t++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + SHA_K[t] + W[t]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  st[0] = (st[0] + a) | 0; st[1] = (st[1] + b) | 0;
  st[2] = (st[2] + c) | 0; st[3] = (st[3] + d) | 0;
  st[4] = (st[4] + e) | 0; st[5] = (st[5] + f) | 0;
  st[6] = (st[6] + g) | 0; st[7] = (st[7] + h) | 0;
}

function loadBlockBE(W, data, off) {
  for (let i = 0; i < 16; i++) {
    const o = off + i * 4;
    W[i] = ((data[o] << 24) | (data[o + 1] << 16) | (data[o + 2] << 8) | data[o + 3]) | 0;
  }
}

/** Continue a SHA-256 computation from `st` over `data`, after `processed`
 *  bytes have already been absorbed, applying the padding. Mutates `st`. */
function sha256Continue(st, data, processed) {
  let off = 0;
  while (off + 64 <= data.length) {
    loadBlockBE(_W, data, off);
    shaExpand(_W);
    shaCompress(st, _W);
    off += 64;
  }

  const rem = data.length - off;
  const tailLen = rem < 56 ? 64 : 128;
  const buf = tailLen === 64 ? _tail.subarray(0, 64) : _tail;
  buf.fill(0);
  buf.set(data.subarray(off), 0);
  buf[rem] = 0x80;

  const bits = (processed + data.length) * 8;
  const end = buf.length;
  buf[end - 4] = bits >>> 24;
  buf[end - 3] = (bits >>> 16) & 255;
  buf[end - 2] = (bits >>> 8) & 255;
  buf[end - 1] = bits & 255;
  const hi = Math.floor(bits / 4294967296);
  buf[end - 8] = hi >>> 24;
  buf[end - 7] = (hi >>> 16) & 255;
  buf[end - 6] = (hi >>> 8) & 255;
  buf[end - 5] = hi & 255;

  for (let o = 0; o < buf.length; o += 64) {
    loadBlockBE(_W, buf, o);
    shaExpand(_W);
    shaCompress(st, _W);
  }
}

function wordsToBytesBE(words, out) {
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    out[i * 4] = w >>> 24;
    out[i * 4 + 1] = (w >>> 16) & 255;
    out[i * 4 + 2] = (w >>> 8) & 255;
    out[i * 4 + 3] = w & 255;
  }
  return out;
}

/** Plain SHA-256 of a byte array. */
export function sha256(bytes) {
  const st = new Uint32Array(SHA_IV);
  sha256Continue(st, bytes, 0);
  return wordsToBytesBE(st, new Uint8Array(32));
}

/** Double SHA-256. Used for the coinbase / merkle tree, not for the block hash. */
export function sha256d(bytes) {
  return sha256(sha256(bytes));
}

/* ------------------------------------------------------------------ */
/* HMAC-SHA256                                                         */
/* ------------------------------------------------------------------ */

export class HmacSha256 {
  constructor() {
    this.istate = new Uint32Array(8);
    this.ostate = new Uint32Array(8);
    this.inner = new Uint32Array(8);
    this.outer = new Uint32Array(8);
    this.innerBytes = new Uint8Array(32);
    this.pad = new Uint8Array(64);
    this.keyLen = 0;
  }

  setKey(key) {
    let k = key;
    if (key.length > 64) k = sha256(key);

    const pad = this.pad;

    pad.fill(0x36);
    for (let i = 0; i < k.length; i++) pad[i] ^= k[i];
    this.istate.set(SHA_IV);
    loadBlockBE(_block, pad, 0);
    shaExpand(_block);
    shaCompress(this.istate, _block);

    pad.fill(0x5c);
    for (let i = 0; i < k.length; i++) pad[i] ^= k[i];
    this.ostate.set(SHA_IV);
    loadBlockBE(_block, pad, 0);
    shaExpand(_block);
    shaCompress(this.ostate, _block);

    this.keyLen = k.length;
    return this;
  }

  /** HMAC of `msg` into `out` (32 bytes). `msg` and `out` may alias. */
  macInto(msg, out) {
    this.inner.set(this.istate);
    sha256Continue(this.inner, msg, 64);
    wordsToBytesBE(this.inner, this.innerBytes);

    this.outer.set(this.ostate);
    sha256Continue(this.outer, this.innerBytes, 64);
    wordsToBytesBE(this.outer, out);
    return out;
  }

  mac(msg) {
    return this.macInto(msg, new Uint8Array(32));
  }
}

/* ------------------------------------------------------------------ */
/* PBKDF2-SHA256                                                       */
/* ------------------------------------------------------------------ */

function pbkdf2Into(key, salt, iterations, dkLen, out, hmac) {
  const ctx = hmac || new HmacSha256();
  ctx.setKey(key);

  const msg = new Uint8Array(salt.length + 4);
  msg.set(salt);
  const u = new Uint8Array(32);
  const t = new Uint8Array(32);

  let pos = 0;
  for (let block = 1; pos < dkLen; block++) {
    msg[salt.length] = (block >>> 24) & 255;
    msg[salt.length + 1] = (block >>> 16) & 255;
    msg[salt.length + 2] = (block >>> 8) & 255;
    msg[salt.length + 3] = block & 255;

    ctx.macInto(msg, u);
    t.set(u);
    for (let c = 1; c < iterations; c++) {
      ctx.macInto(u, u);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
    }

    const take = Math.min(32, dkLen - pos);
    out.set(t.subarray(0, take), pos);
    pos += take;
  }
  return out;
}

export function pbkdf2Sha256(key, salt, iterations, dkLen) {
  return pbkdf2Into(key, salt, iterations, dkLen, new Uint8Array(dkLen));
}

/* ------------------------------------------------------------------ */
/* Salsa20/8, BlockMix, ROMix                                          */
/* ------------------------------------------------------------------ */

const _salsa = new Uint32Array(16);

function rotl(v, c) {
  return (v << c) | (v >>> (32 - c));
}

function salsa208(x) {
  const z = _salsa;
  for (let i = 0; i < 16; i++) z[i] = x[i];

  for (let round = 0; round < 4; round++) {
    x[4] ^= rotl(x[0] + x[12], 7); x[8] ^= rotl(x[4] + x[0], 9);
    x[12] ^= rotl(x[8] + x[4], 13); x[0] ^= rotl(x[12] + x[8], 18);
    x[9] ^= rotl(x[5] + x[1], 7); x[13] ^= rotl(x[9] + x[5], 9);
    x[1] ^= rotl(x[13] + x[9], 13); x[5] ^= rotl(x[1] + x[13], 18);
    x[14] ^= rotl(x[10] + x[6], 7); x[2] ^= rotl(x[14] + x[10], 9);
    x[6] ^= rotl(x[2] + x[14], 13); x[10] ^= rotl(x[6] + x[2], 18);
    x[3] ^= rotl(x[15] + x[11], 7); x[7] ^= rotl(x[3] + x[15], 9);
    x[11] ^= rotl(x[7] + x[3], 13); x[15] ^= rotl(x[11] + x[7], 18);

    x[1] ^= rotl(x[0] + x[3], 7); x[2] ^= rotl(x[1] + x[0], 9);
    x[3] ^= rotl(x[2] + x[1], 13); x[0] ^= rotl(x[3] + x[2], 18);
    x[6] ^= rotl(x[5] + x[4], 7); x[7] ^= rotl(x[6] + x[5], 9);
    x[4] ^= rotl(x[7] + x[6], 13); x[5] ^= rotl(x[4] + x[7], 18);
    x[11] ^= rotl(x[10] + x[9], 7); x[8] ^= rotl(x[11] + x[10], 9);
    x[9] ^= rotl(x[8] + x[11], 13); x[10] ^= rotl(x[9] + x[8], 18);
    x[12] ^= rotl(x[15] + x[14], 7); x[13] ^= rotl(x[12] + x[15], 9);
    x[14] ^= rotl(x[13] + x[12], 13); x[15] ^= rotl(x[14] + x[13], 18);
  }

  for (let i = 0; i < 16; i++) x[i] = (x[i] + z[i]) | 0;
}

/* Scratch space is reused between ROMix calls: allocating a fresh 128 KiB V
   array for every nonce would dominate the cost. */
const scratchCache = new Map();

function getScratch(r, N) {
  const blocks = 2 * r;
  const key = blocks + ':' + N;
  let s = scratchCache.get(key);
  if (!s) {
    s = {
      V: new Uint32Array(16 * blocks * N),
      Y: new Uint32Array(16 * blocks),
      T: new Uint32Array(16),
      X: new Uint32Array(16 * blocks),
    };
    scratchCache.set(key, s);
  }
  return s;
}

function blockMix(X, r, s) {
  const { Y, T } = s;
  const blocks = 2 * r;

  const last = (blocks - 1) * 16;
  for (let i = 0; i < 16; i++) T[i] = X[last + i];

  for (let b = 0; b < blocks; b++) {
    const base = b * 16;
    for (let i = 0; i < 16; i++) T[i] ^= X[base + i];
    salsa208(T);
    for (let i = 0; i < 16; i++) Y[base + i] = T[i];
  }

  // Output the even blocks first, then the odd ones.
  let out = 0;
  for (let b = 0; b < blocks; b += 2) {
    for (let i = 0; i < 16; i++) X[out++] = Y[b * 16 + i];
  }
  for (let b = 1; b < blocks; b += 2) {
    for (let i = 0; i < 16; i++) X[out++] = Y[b * 16 + i];
  }
}

function romix(bytes, N, r) {
  const s = getScratch(r, N);
  const { V, X } = s;
  const words = 32 * r;

  for (let i = 0; i < words; i++) {
    const o = i * 4;
    X[i] = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) | 0;
  }

  for (let i = 0; i < N; i++) {
    V.set(X, i * words);
    blockMix(X, r, s);
  }

  const lastBlockWord = (2 * r - 1) * 16;
  for (let i = 0; i < N; i++) {
    const j = X[lastBlockWord] & (N - 1);
    const base = j * words;
    for (let w = 0; w < words; w++) X[w] ^= V[base + w];
    blockMix(X, r, s);
  }

  for (let i = 0; i < words; i++) {
    const v = X[i];
    const o = i * 4;
    bytes[o] = v & 255;
    bytes[o + 1] = (v >>> 8) & 255;
    bytes[o + 2] = (v >>> 16) & 255;
    bytes[o + 3] = (v >>> 24) & 255;
  }
}

/** scrypt, writing into a caller-provided output buffer. */
export function scryptInto(password, salt, N, r, p, out, hmac, B) {
  const ctx = hmac || new HmacSha256();
  const block = B || new Uint8Array(128 * r * p);

  pbkdf2Into(password, salt, 1, block.length, block, ctx);
  for (let i = 0; i < p; i++) {
    romix(block.subarray(i * 128 * r, (i + 1) * 128 * r), N, r);
  }
  pbkdf2Into(password, block, 1, out.length, out, ctx);
  return out;
}

export function scrypt(password, salt, N, r, p, dkLen) {
  return scryptInto(password, salt, N, r, p, new Uint8Array(dkLen));
}

/* ------------------------------------------------------------------ */
/* Litecoin proof of work                                              */
/* ------------------------------------------------------------------ */

export const LTC_N = 1024;
export const LTC_R = 1;
export const LTC_P = 1;

/** scrypt_1024_1_1_256(header, header) - the raw Litecoin block hash. */
export function litecoinHash(header) {
  return scryptInto(header, header, LTC_N, LTC_R, LTC_P, new Uint8Array(32));
}

/**
 * Litecoin pool difficulty 1 target. Note the 2^16 factor compared with
 * Bitcoin: scrypt pools historically scaled difficulty so that a diff-1 share
 * costs 2^16 hashes, not 2^32.
 */
const LTC_DIFF1 = 0xffffn << 224n; // 0x0000ffff0000...0000
const TWO256 = 1n << 256n;

export function targetFromDifficulty(diff) {
  if (!(diff > 0)) diff = 1;
  const scale = 1n << 32n;
  const d = BigInt(Math.max(1, Math.round(diff * 4294967296)));
  let t = (LTC_DIFF1 * scale) / d;
  if (t >= TWO256) t = TWO256 - 1n;
  return t;
}

/** Decode the compact "nbits" field from a block header into a target. */
export function targetFromBits(bits) {
  const b = Number(bits) >>> 0;
  const exponent = b >>> 24;
  const mantissa = b & 0xffffff;
  if (mantissa === 0) return 0n;
  if (exponent <= 3) return BigInt(mantissa >>> (8 * (3 - exponent)));
  return BigInt(mantissa) << BigInt(8 * (exponent - 3));
}

/** 256-bit target -> 8 display-order words (most significant first). */
export function targetWordsFromBigInt(t) {
  const w = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    w[i] = Number((t >> BigInt(8 * (28 - 4 * i))) & 0xffffffffn) >>> 0;
  }
  return w;
}

/**
 * Raw scrypt output (little-endian) -> display-order words.
 *
 * Litecoin's uint256::ToString() reverses all 32 bytes, so the display value
 * is the full byte reversal, not just a reversal of 32-bit words. Getting this
 * wrong still passes scrypt itself but makes every share look invalid.
 */
export function displayWords(raw, out) {
  const w = out || new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    const o = 28 - i * 4;
    w[i] = ((raw[o + 3] << 24) | (raw[o + 2] << 16) | (raw[o + 1] << 8) | raw[o]) >>> 0;
  }
  return w;
}

export function wordsToHex(words) {
  let s = '';
  for (let i = 0; i < words.length; i++) s += (words[i] >>> 0).toString(16).padStart(8, '0');
  return s;
}

/** Difficulty of a raw scrypt hash. */
export function difficultyOfHash(raw) {
  const dw = displayWords(raw);
  const h = BigInt('0x' + wordsToHex(dw));
  if (h === 0n) return Infinity;
  return Number((LTC_DIFF1 * (1n << 32n)) / h) / 4294967296;
}

/** Difficulty of a hash given as 64-char display-order hex. */
export function difficultyFromDisplayHex(hex) {
  const h = BigInt('0x' + hex);
  if (h === 0n) return Infinity;
  return Number((LTC_DIFF1 * (1n << 32n)) / h) / 4294967296;
}

const HEX = '0123456789abcdef';

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += HEX[bytes[i] >> 4] + HEX[bytes[i] & 15];
  return s;
}

/* ------------------------------------------------------------------ */
/* Mining loop                                                         */
/* ------------------------------------------------------------------ */

/**
 * Reusable scrypt miner. One instance mines one job at a time and keeps all of
 * its working memory, so the hot loop does not allocate.
 */
export class ScryptHasher {
  constructor() {
    this.header = new Uint8Array(80);
    this.raw = new Uint8Array(32);
    this.dw = new Uint32Array(8);
    this.found = new Uint32Array(8);
    this.target = new Uint32Array(8);
    this.hmac = new HmacSha256();
    this.B = new Uint8Array(128);
  }

  /** @param {Uint8Array} header80  header with the nonce bytes zeroed
   *  @param {Uint32Array} target  8 display-order target words */
  setJob(header80, target) {
    this.header.set(header80);
    this.target.set(target);
  }

  /** Mine nonces [start, end). Returns the winning nonce, or -1. */
  mine(start, end) {
    const h = this.header;
    const raw = this.raw;
    const dw = this.dw;
    const T = this.target;

    for (let n = start; n < end; n++) {
      h[76] = n & 255;
      h[77] = (n >>> 8) & 255;
      h[78] = (n >>> 16) & 255;
      h[79] = (n >>> 24) & 255;

      scryptInto(h, h, LTC_N, LTC_R, LTC_P, raw, this.hmac, this.B);
      displayWords(raw, dw);

      let i = 0;
      while (i < 8 && dw[i] === T[i]) i++;
      if (i === 8 || dw[i] < T[i]) {
        this.found.set(dw);
        return n;
      }
    }
    return -1;
  }
}
