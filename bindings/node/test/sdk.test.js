'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const pqward = require('..');

test('seal and open round trip', () => {
  const keys = pqward.generateSealKey();
  assert.ok(Buffer.isBuffer(keys.publicKey) && Buffer.isBuffer(keys.privateKey));
  assert.equal(keys.publicKey.subarray(0, 4).toString(), 'PWSP');

  const context = Buffer.from('invoice 2026-11');
  for (const plaintext of [Buffer.alloc(0), Buffer.from('hello'), Buffer.alloc(100000, 7)]) {
    const envelope = pqward.seal(keys.publicKey, plaintext, context);
    assert.equal(envelope.subarray(0, 4).toString(), 'PWSE');
    assert.deepEqual(pqward.open(keys.privateKey, envelope, context), plaintext);
  }
  // The context is optional and defaults to empty.
  const envelope = pqward.seal(keys.publicKey, Buffer.from('x'));
  assert.deepEqual(pqward.open(keys.privateKey, envelope), Buffer.from('x'));
  assert.deepEqual(pqward.open(keys.privateKey, envelope, Buffer.alloc(0)), Buffer.from('x'));
});

test('typed arrays are accepted as well as buffers', () => {
  const keys = pqward.generateSealKey();
  const envelope = pqward.seal(keys.publicKey, new Uint8Array([1, 2, 3]));
  assert.deepEqual(pqward.open(keys.privateKey, envelope), Buffer.from([1, 2, 3]));
});

test('opening fails with the wrong key, context or data', () => {
  const keys = pqward.generateSealKey();
  const other = pqward.generateSealKey();
  const envelope = pqward.seal(keys.publicKey, Buffer.from('secret'), Buffer.from('a'));
  const failed = /could not open/;
  assert.throws(() => pqward.open(other.privateKey, envelope, Buffer.from('a')), failed);
  assert.throws(() => pqward.open(keys.privateKey, envelope, Buffer.from('b')), failed);
  const changed = Buffer.from(envelope);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => pqward.open(keys.privateKey, changed, Buffer.from('a')), failed);
});

test('sign and verify', () => {
  const keys = pqward.generateSignKey();
  const other = pqward.generateSignKey();
  const message = Buffer.from('release 0.3.0');
  const signature = pqward.sign(keys.privateKey, message);
  assert.equal(signature.length, 7 + 3309);
  assert.equal(pqward.verify(keys.publicKey, message, signature), true);
  assert.equal(pqward.verify(keys.publicKey, Buffer.from('release 0.3.1'), signature), false);
  assert.equal(pqward.verify(other.publicKey, message, signature), false);
});

test('a key of the wrong kind is an error that says so', () => {
  const sealKeys = pqward.generateSealKey();
  const signKeys = pqward.generateSignKey();
  assert.throws(() => pqward.seal(signKeys.publicKey, Buffer.from('x')), /not a seal public key/);
  assert.throws(() => pqward.sign(sealKeys.privateKey, Buffer.from('x')), /not a signing private key/);
  assert.throws(
    () => pqward.verify(sealKeys.publicKey, Buffer.from('x'), Buffer.alloc(10)),
    /not a signing public key/,
  );
});

test('arguments that are not bytes are a TypeError', () => {
  const keys = pqward.generateSealKey();
  for (const bad of ['a string', 42, null, undefined, {}, [1, 2, 3]]) {
    assert.throws(() => pqward.seal(bad, Buffer.from('x')), TypeError);
    assert.throws(() => pqward.seal(keys.publicKey, bad), TypeError);
  }
  assert.throws(() => pqward.seal(keys.publicKey, Buffer.from('x'), 'context'), TypeError);
  assert.throws(() => pqward.verify(keys.publicKey, Buffer.from('x')), TypeError);
});

test('the shared test vectors open and verify', () => {
  const file = path.join(__dirname, '..', '..', '..', 'tests', 'sdk', 'vectors.json');
  const vectors = JSON.parse(fs.readFileSync(file, 'utf8'));
  const bytes = (section, name) => Buffer.from(vectors[section][name], 'hex');
  assert.deepEqual(
    pqward.open(bytes('seal', 'private_key'), bytes('seal', 'envelope'), bytes('seal', 'context')),
    bytes('seal', 'plaintext'),
  );
  assert.equal(
    pqward.verify(bytes('sign', 'public_key'), bytes('sign', 'message'), bytes('sign', 'signature')),
    true,
  );
});
