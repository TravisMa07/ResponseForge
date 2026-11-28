'use strict';
// Frozen Linux mountinfo vectors for the image-only installed-file reader.
// A per-mount ro root may sit over a rw superblock; a covering submount has
// separate provenance even when it also says ro. Sibling mounts are irrelevant.
const assert = require('node:assert/strict');
const test = require('node:test');
const { assertImageMount } = require('../../tools/wazuh-image/qualify.cjs');
const node = '/usr/share/wazuh-dashboard/node/bin/node';
const root = '41 31 0:39 / / ro,relatime - overlay overlay rw,lowerdir=/opaque';
const at = (point, mode = 'rw', id = 45) =>
  `${id} 41 0:44 / ${point} ${mode},nosuid,nodev - tmpfs tmpfs ${mode}`;
const lines = (...entries) => entries.join('\n') + '\n';

// The unsupported profile before implementation is fail-closed. Refusal is
// accepted only from the actual guard, never from an undefined-function error.
for (const [label, path, mounts] of [
  ['read-only root over rw overlay superblock', node, lines(root)],
  ['unrelated writable tmpfs', node, lines(root, at('/tmp'))],
  ['path-prefix sibling mount', node, lines(root, at('/usr/share/wazuh-dashboard/node/bin2'))],
  ['nested mount off the selected branch', node, lines(root, at('/usr/share/wazuh-dashboard/config'))],
]) {
  test(label, () => { assert.equal(typeof assertImageMount, 'function'); assertImageMount(path, mounts); });
}
for (const [label, path, mounts] of [
  ['writable root despite ro superblock', node, lines('41 31 0:39 / / rw,relatime - overlay overlay ro')],
  ['no root record', node, lines(at('/tmp'))],
  ['two root records', node, lines(root, root.replace('41 31', '42 31'))],
  ['writable overmount at ancestor', node, lines(root, at('/usr/share'))],
  ['read-only bind at parent', node, lines(root, at('/usr/share/wazuh-dashboard/node/bin', 'ro'))],
  ['read-only mount on file', node, lines(root, at(node, 'ro'))],
  ['foreign absolute path', '/tmp/node', lines(root)],
  ['lookalike dashboard root', '/usr/share/wazuh-dashboard-old/node/bin/node', lines(root)],
  ['relative path', 'usr/share/wazuh-dashboard/node/bin/node', lines(root)],
  ['parent traversal', '/usr/share/wazuh-dashboard/node/../node/bin/node', lines(root)],
  ['current-directory alias', '/usr/share/wazuh-dashboard/./node/bin/node', lines(root)],
  ['repeated separator alias', '/usr/share/wazuh-dashboard//node/bin/node', lines(root)],
]) {
  test(label, () => { assert.equal(typeof assertImageMount, 'function'); assert.throws(() => assertImageMount(path, mounts)); });
}
