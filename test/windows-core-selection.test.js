const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { SingBoxService } = require('../windows/src/main/sing-box-service');
const { DEFAULT_CONFIG, parseProxyUri } = require('../shared/profile');

const appPath = path.resolve(__dirname, '..');
const bundled = path.join(appPath, 'windows/runtime/sing-box.exe');

test('Windows core selection checks the profile and keeps the last good choice', {
  skip: process.platform !== 'win32' || !fs.existsSync(bundled)
}, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obhod-core-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const service = new SingBoxService({ appPath, userDataPath: dir, resourcesPath: dir, onEvent() {} });
  const file = path.join(dir, 'candidate.exe');
  fs.copyFileSync(bundled, file);
  const profile = structuredClone(DEFAULT_CONFIG);
  profile.tunnels = [parseProxyUri('socks5://192.0.2.50:1080#Example')];
  profile.routing.activeTunnelId = profile.tunnels[0].id;
  service.ruleSets.prepare = async input => input;
  const selected = await service.selectCore(file, profile);
  assert.match(selected.version, /^sing-box version /);
  assert.equal(selected.custom, true);
  assert.equal(await service.findBinary(), file);
  service.process = { killed: false };
  await assert.rejects(service.selectCore(null), /остановите/);
  service.process = null;
  service.ruleSets.prepare = async () => { throw new Error('fixture'); };
  await assert.rejects(service.selectCore(bundled, profile), /проверить ядро/);
  assert.equal(await service.findBinary(), file);
  // The Windows image section can stay locked briefly after execFile exits.
  for (let retry = 0; ; retry++) {
    try { fs.appendFileSync(file, 'changed'); break; }
    catch (error) {
      if (error.code !== 'EBUSY' || retry >= 40) throw error;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
  await assert.rejects(service.findBinary(), /изменён/);
  assert.equal((await service.selectCore(null)).custom, false);
  assert.equal(await service.findBinary(), bundled);
});
