import test from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, scryptSync } from 'node:crypto';

import {
  pbkdf2Sha256,
  litecoinHash,
  hexToBytes,
  wordsToHex,
  displayWords,
} from '../docs/scrypt.js';

/*
 * Real Litecoin genesis header, taken verbatim from a block explorer:
 *   curl https://litecoinspace.org/api/block/<genesis>/header
 *   -> 0100...0000 d9ced4ed...bdd97 b9aa8e4e f0ff0f1e cd513f7c
 */
const HEADER_HEX =
  '01000000' +
  '00'.repeat(32) +
  'd9ced4ed1130f7b7faad9be25323ffafa33232a17c3edf6cfd97bee6bafbdd97' +
  'b9aa8e4e' +
  'f0ff0f1e' +
  'cd513f7c';

const GENESIS_HASH = '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2';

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

  console.log('ours raw       :', Buffer.from(ours).toString('hex'));
  console.log('node raw       :', ref.toString('hex'));
  console.log('node reversed  :', Buffer.from(ref).reverse().toString('hex'));
  console.log('ours display   :', wordsToHex(displayWords(ours)));
  console.log('genesis hash   :', GENESIS_HASH);

  assert.equal(Buffer.from(ours).toString('hex'), ref.toString('hex'));
});

test('which byte order equals the genesis hash', () => {
  const raw = Buffer.from(hexToBytes(HEADER_HEX));
  const ref = scryptSync(raw, raw, 32, { N: 1024, r: 1, p: 1 });
  const forward = ref.toString('hex');
  const reversed = Buffer.from(ref).reverse().toString('hex');
  console.log('forward  :', forward, forward === GENESIS_HASH ? '<== genesis' : '');
  console.log('reversed :', reversed, reversed === GENESIS_HASH ? '<== genesis' : '');
  assert.ok(forward === GENESIS_HASH || reversed === GENESIS_HASH);
});
