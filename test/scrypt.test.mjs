import test from 'node:test';
import assert from 'node:assert/strict';

import {
  sha256,
  sha256d,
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
 * Litecoin has two different 256-bit values per block, and confusing them is
 * the classic scrypt-port bug:
 *
 *   block id / prev-hash : SHA256d of the 80-byte header (this is what
 *                          explorers show and what the next block links to)
 *   proof of work hash   : scrypt(header, header, N=1024, r=1, p=1), printed
 *                          in reverse byte order
 *
 * So the genesis *id* is 12a765e3..., while its scrypt PoW hash is a
 * different number that actually meets the 0x1e0ffff0 target.
 */

const GENESIS_HEADER =
  '01000000' +
  '00'.repeat(32) +
  'd9ced4ed1130f7b7faad9be25323ffafa33232a17c3edf6cfd97bee6bafbdd97' +
  'b9aa8e4e' +
  'f0ff0f1e' +
  'cd513f7c';

const GENESIS_ID = '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2';

/* Official vectors from litecoin-project/litecoin src/test/scrypt_tests.cpp.
 * `expected` is uint256::ToString(), i.e. the scrypt output reversed. */
const VECTORS = [
  {
    header:
      '020000004c1271c211717198227392b029a64a7971931d351b387bb80db027f2' +
      '70411e398a07046f7d4a08dd815412a8712f874a7ebf0507e3878bd24e20a3b7' +
      '3fd750a667d2f451eac7471b00de6659',
    pow: '00000000002bef4107f882f6115e0b01f348d21195dacd3582aa2dabd7985806',
  },
  {
    header:
      '0200000011503ee6a855e900c00cfdd98f5f55fffeaee9b6bf55bea9b852d9de' +
      '2ce35828e204eef76acfd36949ae56d1fbe81c1ac9c0209e6331ad56414f9072' +
      '506a77f8c6faf551eac7471b00389d01',
    pow: '00000000003a0d11bdd5eb634e08b7feddcfbbf228ed35d250daf19f1c88fc94',
  },
  {
    header:
      '02000000a72c8a177f523946f42f22c3e86b8023221b4105e8007e59e81f6beb' +
      '013e29aaf635295cb9ac966213fb56e046dc71df5b3f7f67ceaeab24038e743f' +
      '883aff1aaafaf551eac7471b0166249b',
    pow: '00000000000b40f895f288e13244728a6c2d9d59d8aff29c65f8dd5114a8ca81',
  },
  {
    header:
      '010000007824bc3a8a1b4628485eee3024abd8626721f7f870f8ad4d2f33a271' +
      '55167f6a4009d1285049603888fe85a84b6c803a53305a8d497965a5e896e1a0' +
      '0568359589faf551eac7471b0065434e',
    pow: '00000000003007005891cd4923031e99d8e8d72f6e8e7edc6a86181897e105fe',
  },
  {
    header:
      '0200000050bfd4e4a307a8cb6ef4aef69abc5c0f2d579648bd80d7733e1ccc3f' +
      'bc90ed664a7f74006cb11bde87785f229ecd366c2d4e44432832580e0608c579' +
      'e4cb76f383f7f551eac7471b00c36982',
    pow: '000000000018f0b426a4afc7130ccb47fa02af730d345b4fe7c7724d3800ec8c',
  },
];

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

test('all five official Litecoin scrypt vectors match', () => {
  for (const { header, pow } of VECTORS) {
    assert.equal(header.length, 160, 'vector header must be 80 bytes');
    const raw = litecoinHash(hexToBytes(header));
    assert.equal(wordsToHex(displayWords(raw)), pow);
  }
});

test('ScryptHasher finds each official vector nonce', () => {
  for (const { header, pow } of VECTORS) {
    const bytes = hexToBytes(header);
    const nonce = (bytes[76] | (bytes[77] << 8) | (bytes[78] << 16) | (bytes[79] << 24)) >>> 0;

    const mid = bytes.slice();
    mid[76] = mid[77] = mid[78] = mid[79] = 0;

    const hasher = new ScryptHasher();
    hasher.setJob(mid, targetWordsFromBigInt(BigInt('0x' + pow)));
    assert.equal(hasher.mine(nonce, nonce + 1), nonce);
    assert.equal(wordsToHex(hasher.found), pow);
  }
});

test('ScryptHasher rejects a share hash just above the target', () => {
  const { header, pow } = VECTORS[0];
  const bytes = hexToBytes(header);
  const nonce = (bytes[76] | (bytes[77] << 8) | (bytes[78] << 16) | (bytes[79] << 24)) >>> 0;

  const mid = bytes.slice();
  mid[76] = mid[77] = mid[78] = mid[79] = 0;

  const hasher = new ScryptHasher();
  hasher.setJob(mid, targetWordsFromBigInt(BigInt('0x' + pow) - 1n));
  assert.equal(hasher.mine(nonce, nonce + 1), -1);
});

test('litecoin genesis block id is SHA256d of the header', () => {
  const id = wordsToHex(displayWords(sha256d(hexToBytes(GENESIS_HEADER))));
  assert.equal(id, GENESIS_ID);
});

test('litecoin genesis scrypt proof of work is valid but is not the block id', () => {
  const pow = wordsToHex(displayWords(litecoinHash(hexToBytes(GENESIS_HEADER))));
  assert.equal(pow, '0000050c34a64b415b6b15b37f2216634b5b1669cb9a2e38d76f7213b0671e00');
  assert.notEqual(pow, GENESIS_ID);
  assert.ok(BigInt('0x' + pow) <= targetFromBits(0x1e0ffff0));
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

test('difficultyOfHash round-trips with targetFromDifficulty', () => {
  const diff = 1024;
  const target = targetFromDifficulty(diff);
  const words = targetWordsFromBigInt(target);
  const raw = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = words[i];
    const o = 28 - i * 4;
    // displayWords() reverses every byte, so rebuild little-endian raw bytes.
    raw[o] = w & 255;
    raw[o + 1] = (w >>> 8) & 255;
    raw[o + 2] = (w >>> 16) & 255;
    raw[o + 3] = w >>> 24;
  }
  assert.equal(wordsToHex(displayWords(raw)), target.toString(16).padStart(64, '0'));
  const back = difficultyOfHash(raw);
  assert.ok(Math.abs(back - diff) / diff < 1e-6, `expected ~${diff}, got ${back}`);
});
