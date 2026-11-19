#!/usr/bin/env node
'use strict';
// A minimal command line over the Node package, for the cross-language test.
const fs = require('node:fs');
const path = require('node:path');
const pqward = require(path.join(__dirname, '..', '..', 'bindings', 'node'));

const [command, key, ...rest] = process.argv.slice(2);
const read = (file) => fs.readFileSync(file);
try {
  if (command === 'seal') {
    fs.writeFileSync(rest[1], pqward.seal(read(key), read(rest[0]), Buffer.from(rest[2] || '')));
  } else if (command === 'open') {
    fs.writeFileSync(rest[1], pqward.open(read(key), read(rest[0]), Buffer.from(rest[2] || '')));
  } else if (command === 'sign') {
    fs.writeFileSync(rest[1], pqward.sign(read(key), read(rest[0])));
  } else if (command === 'verify') {
    process.exit(pqward.verify(read(key), read(rest[0]), read(rest[1])) ? 0 : 1);
  } else {
    process.exit(64);
  }
} catch (error) {
  console.error(String(error.message || error));
  process.exit(1);
}
