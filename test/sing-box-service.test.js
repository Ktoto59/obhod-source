const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const { SingBoxService } = require('../windows/src/main/sing-box-service');

test('restarts a running engine when routing rules are applied', async () => {
  const calls = [];
  const service = Object.create(SingBoxService.prototype);
  service.isRunning = () => true;
  service.emit = (type, message) => calls.push(['emit', type, message]);
  service.stop = async () => { calls.push(['stop']); };
  service.start = async (profile) => { calls.push(['start', profile]); return { running: true, error: null }; };
  const profile = { routing: { presetIds: ['discord'] } };

  const status = await service.restart(profile);

  assert.deepEqual(status, { running: true, error: null });
  assert.deepEqual(calls.map((item) => item[0]), ['emit', 'stop', 'start']);
  assert.equal(calls[0][2], 'Применяем новые правила маршрутизации…');
  assert.equal(calls[2][1], profile);
});

test('starts directly when applying rules to a stopped engine', async () => {
  const service = Object.create(SingBoxService.prototype);
  service.isRunning = () => false;
  service.start = async () => ({ running: true, error: null });
  service.stop = async () => assert.fail('stop must not be called');

  assert.deepEqual(await service.restart({}), { running: true, error: null });
});

test('validates a profile and performs a protocol handshake before saving', async () => {
  const server = net.createServer((socket) => socket.end());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const service = Object.create(SingBoxService.prototype);
    service.probeTunnel = async () => ({ latency: 42 });
    const result = await service.testTunnel({
      type: 'vless', name: 'Local test', server: '127.0.0.1', serverPort: port,
      uuid: '11111111-1111-4111-8111-111111111111'
    });
    assert.equal(result.ok, true);
    assert.match(result.message, /соединение установлено/i);
    assert.equal(result.latency, 42);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('checks the active tunnel with a real request through its route', async () => {
  const service = Object.create(SingBoxService.prototype);
  service.isRunning = () => true;
  service.controllerPort = 39090;
  service.activeTunnel = async () => ({ id: 'backup', name: 'Backup', type: 'vless', server: 'backup.example.com' });
  service.requestJson = async (port, requestPath) => {
    assert.equal(port, 39090);
    assert.match(requestPath, /tunnel-backup\/delay/);
    assert.match(requestPath, /generate_204/);
    return { delay: 42 };
  };

  assert.deepEqual(await service.connectionInfo({ routing: { testUrl: 'https://www.gstatic.com/generate_204' } }), {
    tunnelId: 'backup', name: 'Backup', type: 'vless', host: 'backup.example.com', latency: 42, available: true
  });
});

test('reports an unavailable route without relying on ICMP', async () => {
  const service = Object.create(SingBoxService.prototype);
  service.isRunning = () => true;
  service.controllerPort = 39090;
  service.activeTunnel = async () => ({ id: 'awg', name: 'AWG', type: 'awg', endpointHost: 'vpn.example.com' });
  service.requestJson = async () => { throw new Error('timeout'); };

  assert.deepEqual(await service.connectionInfo({ routing: {} }), {
    tunnelId: 'awg', name: 'AWG', type: 'awg', host: 'vpn.example.com', latency: null, available: false
  });
});

test('translates proxy authentication and connectivity failures into useful messages', () => {
  const service = Object.create(SingBoxService.prototype);
  assert.match(service.explainProbeFailure(new Error('proxy authentication failed')), /имя пользователя и пароль/i);
  assert.match(service.explainProbeFailure(new Error('connectex: actively refused')), /адрес, порт/i);
  assert.match(service.explainProbeFailure(new Error('context deadline exceeded')), /не ответил вовремя/i);
  assert.doesNotMatch(service.explainProbeFailure(new Error('https://alice:secret@example.com')), /alice|secret/i);
});

// Check the state at configuration handoff, before the child can start.
// The simulated write failure also exercises cleanup before "check".
test('reserves both local probe ports through configuration and cleans up a failed write', async (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const service = Object.create(SingBoxService.prototype);
  service.findBinary = async () => process.execPath;
  const createServer = net.createServer;
  const servers = [];
  t.mock.method(net, 'createServer', (...args) => {
    const server = createServer(...args);
    servers.push(server);
    return server;
  });
  const write = fs.writeFileSync;
  let folder, snapshot;
  t.mock.method(fs, 'writeFileSync', (name, data, ...rest) => {
    if (path.basename(name) !== 'probe.json') return write(name, data, ...rest);
    folder = path.dirname(name);
    const config = JSON.parse(data);
    const controller = Number(config.experimental.clash_api.external_controller.split(':').at(-1));
    const mixed = config.inbounds.find(i => i.type === 'mixed').listen_port;
    const ports = servers.filter(s => s.listening).map(s => s.address().port);
    snapshot = [controller !== mixed, ports.includes(controller), ports.includes(mixed), new Set(ports).size];
    throw new Error('controlled failure writing probe');
  });
  t.after(() => {
    for (const server of servers) if (server.listening) server.close();
    if (folder && path.dirname(folder) === path.resolve(os.tmpdir()) &&
        path.basename(folder).startsWith('obhod-tunnel-test-') && fs.existsSync(folder)) {
      fs.rmdirSync(folder);
    }
  });
  const tunnel = { id: 'probe', name: 'Probe', type: 'http', server: '127.0.0.1', serverPort: 12345 };
  await assert.rejects(service.probeTunnel(tunnel, 'http://127.0.0.1:12346/'), /controlled failure writing probe/);
  assert.deepEqual({ snapshot, open: servers.filter(s => s.listening).length, temporary: fs.existsSync(folder) },
    { snapshot: [true, true, true, 3], open: 0, temporary: false });
});

test('rejects probe startup on a child error without waiting for the readiness timeout', async t => {
  const { EventEmitter } = require('node:events');
  const service = Object.create(SingBoxService.prototype);
  const child = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter() });
  const socket = Object.assign(new EventEmitter(), { setTimeout() {}, destroy() {} });
  t.mock.method(net, 'createConnection', () => socket);
  const ready = service.waitUntilReady(child, 2080);
  try {
    child.emit('error', new Error('start failed'));
    await assert.rejects(ready, /start failed/);
    assert.equal(child.listenerCount('error'), 0);
    assert.equal(child.listenerCount('exit'), 0);
    assert.equal(child.stdout.listenerCount('data'), 0);
    assert.equal(child.stderr.listenerCount('data'), 0);
  } finally {
    child.emit('exit', 1);
    await ready.catch(() => {});
  }
});
