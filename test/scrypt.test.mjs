import test from 'node:test';
import assert from 'node:assert/strict';

import {
  sha256,
  scrypt,
  litecoinHash,
  displayWords,
  wordsToHex,
  targetFromBits,
  targetFromDifficulty,
  targetWordsFromBigInt,
  difficultyOfHash,
  ScryptHasher,
  hexToBytes,
} from '../docs/scrypt.js';

/*
 * Litecoin genesis block, from litecoin-project/litecoin src/chainparams.cpp:
 *   nTime  = 1317972665
 *   nNonce = 2084524493
 *   nBits  = 0x1e0ffff0
 *   hash   = 12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2
 *
 * Neither prevhash nor merkle root are checked here; we only need a real
 * 80-byte header whose scrypt hash is known.
 */
const GENESIS_HEADER =
  '01000000' +
  '00'.repeat(32) +
  'd9ced4ed1130f7b7faad9be25323ffafa33232a17c3edf6cfd97bee6bafbdd97' +
  'b9aa8e4e' +
  'f00f0f1e' +
  'cd513f7c';

const GENESIS_HASH = '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2';
const GENESIS_NONCE = 2084524493;

test('sha256 matches the empty-string digest', () => {
  assert.equal(
    Buffer.from(sha256(new Uint8Array(0))).toString('hex'),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  );
});

test('scrypt passes the RFC 7914 test vector (N=16, r=1, p=1)', () => {
  const out = scrypt(new TextEncoder().encode(''), new TextEncoder().encode(''), 16, 1, 1, 64);
  assert.equal(
    Buffer.from(out).toString('hex'),
    '77d6576238657b203b19ca42c18a0497' +
      'f16b4844e3074ae8dfdffa3fede21442' +
      'fcd0069ded0948f8326a753a0fc81f17' +
      'e8d3e0fb2e0d3628cf35e20c38d18906',
  );
});

test('litecoin scrypt hash reproduces the genesis block hash', () => {
  const raw = litecoinHash(hexToBytes(GENESIS_HEADER));
  assert.equal(wordsToHex(displayWords(raw)), GENESIS_HASH);
});

test('targetFromBits decodes the genesis nbits', () => {
  const t = targetFromBits(0x1e0ffff0);
  assert.equal(
    t.toString(16).padStart(64, '0'),
    '00000ffff0000000000000000000000000000000000000000000000000000000',
  );
});

test('difficulty 1 uses the scrypt target (0xffff << 224)', () => {
  assert.equal(targetFromDifficulty(1).toString(16), 'ffff' + '0'.repeat(56));
});

test('ScryptHasher finds the genesis nonce against the genesis hash', () => {
  const header = hexToBytes(GENESIS_HEADER);
  const mid = header.slice();
  mid[76] = mid[77] = mid[78] = mid[79] = 0;

  const hasher = new ScryptHasher();
  hasher.setJob(mid, targetWordsFromBigInt(BigInt('0x' + GENESIS_HASH)));
  assert.equal(hasher.mine(GENESIS_NONCE, GENESIS_NONCE + 1), GENESIS_NONCE);
  assert.equal(wordsToHex(hasher.found), GENESIS_HASH);
});

test('ScryptHasher rejects a hash just above the target', () => {
  const header = hexToBytes(GENESIS_HEADER);
  const mid = header.slice();
  mid[76] = mid[77] = mid[78] = mid[79] = 0;

  const hasher = new ScryptHasher();
  hasher.setJob(mid, targetWordsFromBigInt(BigInt('0x' + GENESIS_HASH) - 1n));
  assert.equal(hasher.mine(GENESIS_NONCE, GENESIS_NONCE + 1), -1);
});

test('difficultyOfHash round-trips with targetFromDifficulty', () => {
  const diff = 1024;
  const target = targetFromDifficulty(diff);
  // Build a raw hash whose display value equals the target.
  const words = targetWordsFromBigInt(target);
  const raw = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = words[i];
    const o = 28 - i * 4;
    raw[o] = w >>> 24;
    raw[o + 1] = (w >>> 16) & 255;
    raw[o + 2] = (w >>> 8) & 255;
    raw[o + 3] = w & 255;
  }
  assert.equal(wordsToHex(displayWords(raw)), target.toString(16).padStart(64, '0'));
  const back = difficultyOfHash(raw);
  assert.ok(Math.abs(back - diff) / diff < 1e-6, `expected ~${diff}, got ${back}`);
});
