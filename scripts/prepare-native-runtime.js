// SPDX-License-Identifier: Apache-2.0
// Use only the two fixed Windows variants from the local build matrix.
'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { NativeClient } = require('../windows/src/main/native-client');
const manifest = require('../legal/native-runtime.json');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'artifacts', 'native-switch');
const variants = [
  { flavor: 'full', profile: 'full', name: 'obhod-core.exe' },
  { flavor: 'proxy', profile: 'router', name: 'obhod-core-proxy.exe' }
];
const docs = ['COPYING', 'NOTICE', 'THIRD-PARTY.txt', 'WINTUN-LICENSE.txt', 'modules.json'];
const hash = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

async function prepareRuntime({
  matrix = process.env.OBHOD_NATIVE_MATRIX || path.join(output, 'final'),
  notices = process.env.OBHOD_NATIVE_NOTICES || path.join(output, 'packages', 'notices'),
  runtime = path.join(root, 'windows', 'runtime'), verify = false
} = {}) {
  assert.equal(process.platform, 'win32');
  if (!fs.existsSync(matrix) || !fs.existsSync(notices)) {
    throw new Error('Не найдены сборки Native или их лицензии. Подготовьте их по инструкции windows/README.md.');
  }
  const modules = JSON.parse(fs.readFileSync(path.join(notices, 'modules.json'), 'utf8'));
  const files = [];
  for (const doc of docs) {
    const source = path.join(notices, doc);
    assert.ok(fs.statSync(source).size > 0);
    if (['COPYING', 'NOTICE', 'WINTUN-LICENSE.txt'].includes(doc)) {
      const original = path.join(root, 'obhod-core', doc);
      if (fs.existsSync(original)) assert.equal(hash(source), hash(original), doc);
    }
    files.push({source, target: path.join(runtime, 'native-licenses', doc), checksum: hash(source)});
  }
  const bins = {};
  for (const { flavor, profile, name } of variants) {
    const key = profile + '/windows-amd64';
    const dir = path.resolve(matrix, key);
    const source = path.join(dir, 'obhod-core.exe');
    const checksum = hash(source);
    assert.equal(checksum, manifest['windows-amd64'][flavor], 'Native ' + flavor + ' SHA-256 differs from legal/native-runtime.json');
    assert.deepEqual(fs.readFileSync(path.join(dir, 'SHA256SUMS'), 'ascii').trim().split(/\s+/), [checksum, 'obhod-core.exe']);
    assert.ok(modules[key]?.includes('github.com/sagernet/sing'), 'Missing module licenses for ' + key);
    const target = path.join(runtime, name);
    files.push({source, target, checksum});
    bins[flavor] = verify ? target : source;
  }
  const check = () => {
    for (const {target, checksum} of files) assert.equal(hash(target), checksum, path.basename(target));
  };
  if (verify) check();
  const client = new NativeClient({binary: bins.full, proxyBinary: bins.proxy, userDataPath: runtime});
  const caps = {};
  for (const {flavor} of variants) {
    caps[flavor] = await client.capabilities(flavor);
    assert.equal(caps[flavor].version, manifest.version);
    assert.equal(caps[flavor].build, manifest.build);
    assert.equal(caps[flavor].go, manifest.toolchain);
  }
  assert.equal(fs.readFileSync(path.join(notices,'NOTICE'),'utf8').split(/\r?\n/)[0], 'Obhod Native Core ' + caps.full.version);
  if (!verify) {
    fs.mkdirSync(path.join(runtime, 'native-licenses'), {recursive:true});
    for (const {source, target, checksum} of files) {
      if (!fs.existsSync(target) || hash(target) !== checksum) fs.copyFileSync(source, target);
    }
    check();
  }
  return caps;
}
module.exports = {prepareRuntime, hash};
if (require.main === module) {
  prepareRuntime().then(caps => console.log('Native full + proxy verified', caps.full.version))
    .catch(error => { console.error(error.message); process.exitCode = 1; });
}
