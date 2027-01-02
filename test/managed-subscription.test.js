const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DEFAULT_CONFIG, parseProxyUri } = require('../shared/profile');
const { ProfileStore } = require('../windows/src/main/profile-store');
const { SubscriptionService } = require('../windows/src/main/subscription-service');

const source = 'https://provider.example/subscription/private-token';
const server = (address, label) => `vless://11111111-1111-4111-8111-111111111111@${address}:443?security=tls&sni=example.org#${label}`;

test('managed subscription retains selected IDs, stages real changes and retries failed refreshes', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'obhod-subscription-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const encryption = {
    isEncryptionAvailable: () => true,
    encryptString: value => Buffer.from(value),
    decryptString: value => value.toString()
  };
  const store = new ProfileStore(directory, encryption);
  let body = [server('192.0.2.1', 'Primary'), server('192.0.2.2', 'Backup')].join('\n');
  let clock = Date.now();
  let engine = {};
  let onChange;
  const subscriptions = new SubscriptionService({
    store, canSave: () => true, onChange: status => onChange?.(status), running: () => engine, now: () => clock,
    fetchImpl: async (url, request) => {
      assert.equal(url, source);
      assert.equal(request.httpsOnly, true);
      return new Response(body);
    }
  });
  t.after(() => clearTimeout(subscriptions.timer));
  const manual = parseProxyUri('socks5://127.0.0.1:1080#Manual');
  store.save({ ...DEFAULT_CONFIG, tunnels: [manual] });
  await assert.rejects(subscriptions.refresh('http://provider.example/unsafe'), /HTTPS/);
  const first = await subscriptions.refresh(source);
  assert.equal(first.tunnels.length, 3);
  assert.equal(first.routing.activeTunnelId, manual.id);
  assert.ok(!fs.readFileSync(store.filePath, 'utf8').includes('private-token'));
  assert.ok(!JSON.stringify(subscriptions.status()).includes('private-token'));
  assert.equal(subscriptions.status().subscription.nextAt, clock + 6 * 3600000);
  subscriptions.save({ ...first, routing: { ...first.routing, activeTunnelId: first.subscriptionIds[0],
    failoverEnabled: true, failoverTunnelIds: first.subscriptionIds } });

  body = [server('192.0.2.3', 'Primary'), server('192.0.2.2', 'Backup')].join('\n');
  const fresh = await subscriptions.refresh();
  assert.deepEqual(fresh.subscriptionIds, first.subscriptionIds);
  assert.deepEqual(fresh.routing.failoverTunnelIds, first.subscriptionIds);
  assert.equal(fresh.routing.activeTunnelId, first.subscriptionIds[0]);
  assert.equal(fresh.tunnels[1].server, '192.0.2.3');
  assert.equal(subscriptions.status().pending, true);
  assert.throws(() => subscriptions.save(first), /список подключений обновился/i);

  engine = {};
  assert.equal(subscriptions.status().pending, false);
  body = '';
  clock += 10000;
  await assert.rejects(subscriptions.refresh(), /не удалось обновить/i);
  assert.deepEqual(subscriptions.view(), fresh);
  assert.equal(subscriptions.status().subscription.nextAt, clock + 15 * 60000);
  clock = subscriptions.status().subscription.nextAt;
  body = [server('192.0.2.3', 'Primary'), server('192.0.2.2', 'Backup')].join('\n');
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Scheduled subscription retry did not complete.')), 4000);
    onChange = status => {
      if (status.busy || status.subscription.failed) return;
      clearTimeout(timeout);
      onChange = null;
      resolve();
    };
    subscriptions.schedule();
  });
  assert.equal(subscriptions.status().subscription.nextAt, clock + 6 * 3600000);
  subscriptions.changeInterval(0);
  assert.equal(subscriptions.status().subscription.nextAt, 0);
  subscriptions.detach();
  assert.equal(subscriptions.status().subscription, null);
  assert.deepEqual(store.load().tunnels, fresh.tunnels);
});
