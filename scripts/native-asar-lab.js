// SPDX-License-Identifier: Apache-2.0
// Unpackaged Electron host, packaged modules and assets. This file and the
// fixture it supplies are never included in the application.
'use strict';
const { app } = require('electron');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

assert.equal(process.platform, 'win32');
assert.equal(app.isPackaged, false);
assert.ok(process.argv.includes('--native-ui-lab'));
assert.ok(!process.argv.includes('--dedicated-vm-tun'));
assert.ok(process.env.OBHOD_TEST_ASAR && process.env.OBHOD_NATIVE_UI_DIR);
const archive = path.resolve(process.env.OBHOD_TEST_ASAR);
assert.equal(path.basename(archive), 'app.asar');
const meta = JSON.parse(fs.readFileSync(path.join(archive,'package.json'),'utf8'));
assert.equal(meta.main, 'windows/src/main/main.js');
if (process.argv.includes('--public-release')) {
  assert.equal(meta.version, require('../package.json').version);
  assert.equal(meta.obhodNativePreview, undefined);
} else assert.equal(meta.obhodNativePreview, true);
const filename = path.join(archive,meta.main);
const runtime = path.join(path.dirname(archive),'runtime');
for (const [key,name] of [['OBHOD_NATIVE_BINARY','obhod-core.exe'],['OBHOD_NATIVE_PROXY_BINARY','obhod-core-proxy.exe']]) {
  const file = path.join(runtime,name);
  assert.ok(fs.statSync(file).isFile());
  process.env[key] = file;
}
if (app.setAppPath) app.setAppPath(archive);
const main = new Module(filename, module);
let supplied = false;
main.require = function(request) {
  if (request !== '../../../scripts/native-windows-lab') return Module.prototype.require.call(this,request);
  assert.equal(supplied, false);
  supplied = true;
  return require('./native-windows-lab');
};
main.load(filename);
assert.ok(supplied);
for (const name of ['native-service','profile-store','backend-service','subscription-service']) {
  const packaged = path.join(archive,'windows','src','main',name+'.js');
  assert.ok(require.cache[packaged], 'Missing packaged module '+name);
}
