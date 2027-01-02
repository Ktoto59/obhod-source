// SPDX-License-Identifier: Apache-2.0
// electron-builder can silently omit transitive packages when node_modules
// comes from a linked worktree. Check resolution from each importing package.
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const asar = require('@electron/asar');
const lock = require('../package-lock.json').packages;
const {hash} = require('./prepare-native-runtime');

function checkArchive(file) {
  const paths = new Set(asar.listPackage(file).map(p => p.replaceAll('\\','/').replace(/^\//,'')));
  const read = name => JSON.parse(asar.extractFile(file, path.normalize(name)).toString('utf8'));
  const visited = new Set();
  function visit(source, packed) {
    if (visited.has(packed)) return;
    visited.add(packed);
    for (const dep of Object.keys(lock[source].dependencies || {})) {
      const candidates = (parent) => {
        const names = [];
        while (parent) {
          names.push(parent + '/node_modules/' + dep);
          parent = parent.includes('/node_modules/') ? parent.slice(0,parent.lastIndexOf('/node_modules/')) : '';
        }
        return names.concat('node_modules/' + dep);
      };
      const entry = candidates(packed).find(n => paths.has(n + '/package.json'));
      const expected = candidates(source).find(n => lock[n]);
      assert.ok(entry && expected, 'Missing packaged dependency ' + dep + ' for ' + (packed || 'app'));
      const manifest = read(entry + '/package.json');
      assert.equal(manifest.name,dep);
      assert.equal(manifest.version,lock[expected].version,entry);
      visit(expected,entry);
    }
  }
  visit('', '');
  console.log('Verified production dependencies in app.asar:',visited.size - 1);
}

async function afterPack({appOutDir}) {
  const resources = path.join(appOutDir,'resources');
  checkArchive(path.join(resources,'app.asar'));
  for (const name of require('../package.json').build.extraResources[0].filter) {
    const local = path.join(__dirname,'../windows/runtime',name);
    assert.equal(hash(path.join(resources,'runtime',name)),hash(local),name);
  }
}
module.exports = afterPack;
module.exports.checkArchive = checkArchive;
