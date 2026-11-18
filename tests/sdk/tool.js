#!/usr/bin/env node
'use strict';
// A minimal command line over the Node package, for the cross-language test.
const fs = require('node:fs');
const path = require('node:path');
const quantumkit = require(path.join(__dirname, '..', '..', 'bindings', 'node'));

const [command, key, ...rest] = process.argv.slice(2);
const read = (file) => fs.readFileSync(file);
try {
  if (command === 'seal') {
    fs.writeFileSync(rest[1], quantumkit.seal(read(key), read(rest[0]), Buffer.from(rest[2] || '')));
  } else if (command === 'open') {
    fs.writeFileSync(rest[1], quantumkit.open(read(key), read(rest[0]), Buffer.from(rest[2] || '')));
  } else if (command === 'sign') {
    fs.writeFileSync(rest[1], quantumkit.sign(read(key), read(rest[0])));
  } else if (command === 'verify') {
    process.exit(quantumkit.verify(read(key), read(rest[0]), read(rest[1])) ? 0 : 1);
  } else {
    process.exit(64);
  }
} catch (error) {
  console.error(String(error.message || error));
  process.exit(1);
}
