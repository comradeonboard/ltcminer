import test from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, scryptSync } from 'node:crypto';

import {
  pbkdf2Sha256,
  litecoinHash,
  sha256d,
  hexToBytes,
  wordsToHex,
  displayWords,
} from '../docs/scrypt.js';

/*
 * Independent implementation cross-check. `node:crypto` computes the same
 * scrypt/PBKDF2 primitives, so if these agree then the hand-written code in
 * docs/scrypt.js is doing the crypto correctly and any remaining bug must be
 * in byte ordering or target math.
 */

const HEADER_HEX =
  '01000000' +
  '00'.repeat(32) +
  'd9ced4ed1130f7b7faad9be25323ffafa33232a17c3edf6cfd97bee6bafbdd97' +
  'b9aa8e4e' +
  'f0ff0f1e' +
  'cd513f7c';

/* Block id (what explorers show) is SHA256d, not scrypt. */
const GENESIS_ID = '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2';

test('PBKDF2-SHA256 with an 80-byte key matches node:crypto', () => {
  const header = hexToBytes(HEADER_HEX);
  const ours = pbkdf2Sha256(header, header, 1, 128);
  const ref = pbkdf2Sync(Buffer.from(header), Buffer.from(header), 1, 128, 'sha256');
  assert.equal(Buffer.from(ours).toString('hex'), ref.toString('hex'));
});

test('scrypt(1024,1,1) raw output matches node:crypto', () => {
  const header = hexToBytes(HEADER_HEX);
  const ours = litecoinHash(header);
  const ref = scryptSync(Buffer.from(header), Buffer.from(header), 32, {
    N: 1024,
    r: 1,
    p: 1,
  });

  assert.equal(Buffer.from(ours).toString('hex'), ref.toString('hex'));
});

test('display order is the full byte reversal of raw scrypt output', () => {
  const header = hexToBytes(HEADER_HEX);
  const ours = litecoinHash(header);
  const reversed = Buffer.from(ours).reverse().toString('hex');
  assert.equal(wordsToHex(displayWords(ours)), reversed);
});

test('genesis block id is SHA256d of the header', () => {
  const id = wordsToHex(displayWords(sha256d(hexToBytes(HEADER_HEX))));
  assert.equal(id, GENESIS_ID);
});
