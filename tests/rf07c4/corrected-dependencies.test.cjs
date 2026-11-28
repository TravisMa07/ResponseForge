'use strict';
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {verifiedDiagnosticModules} = require('../../tools/wazuh-image/qualify.cjs');
const names = ['a/index.js','a/package.json','a/license','b/index.js','b/package.json','b/license'];
const bytes = Buffer.from('original benign fixture');
const digest = createHash('sha256').update(bytes).digest('hex');
const entries = names.map(path => ({path, size: bytes.length, sha256: digest}));
assert.deepEqual(verifiedDiagnosticModules(entries, () => bytes), [names[0], names[3]]);
for (const modified of names) {
  assert.throws(() => verifiedDiagnosticModules(entries, name => name === modified ? Buffer.alloc(bytes.length) : bytes));
}
