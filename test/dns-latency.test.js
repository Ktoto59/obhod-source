const test = require('node:test');
const assert = require('node:assert/strict');
const { exchangeBootstrap, inspectResponse, makeQuery, queryHttps, resolveServer, testDnsLatency } = require('../windows/src/main/dns-latency');
const { BOOTSTRAP_HOSTS } = require('../shared/dns');

function answerFor(query, address = [93, 184, 216, 34]) {
  const headerAndQuestion = Buffer.from(query);
  headerAndQuestion.writeUInt16BE(0x8180, 2);
  headerAndQuestion.writeUInt16BE(1, 6);
  return Buffer.concat([
    headerAndQuestion,
    Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...address])
  ]);
}

test('builds a DNS query and validates its response', () => {
  const query = makeQuery('example.com');
  const response = answerFor(query.packet);
  assert.equal(inspectResponse(response, query.id), true);
  assert.equal(inspectResponse(response, query.id, true), '93.184.216.34');
});

test('rejects plaintext diagnostics before contacting the server', async () => {
  for (const protocol of ['udp', 'tcp']) {
    await assert.rejects(testDnsLatency({ protocol, server: '127.0.0.1' }), /DoH или DoT/);
  }
});

test('bootstrap retries timeout, TLS failure and a zero address, with no provider fallback', async () => {
  const query = makeQuery('vpn.example');
  const calls = [];
  const exchange = async (host, ip, path, packet, id, timeout) => {
    calls.push(ip);
    assert.equal(host, BOOTSTRAP_HOSTS[ip]);
    assert.equal(path, '/dns-query');
    assert.equal(timeout, 20);
    assert.equal(id, query.id);
    if (ip === '1.1.1.1') throw new Error('timeout');
    if (ip === '1.0.0.1') throw new Error('TLS certificate');
    return answerFor(packet, ip === '8.8.8.8' ? [0, 0, 0, 0] : [93, 184, 216, 34]);
  };
  const addresses = Object.keys(BOOTSTRAP_HOSTS);
  const answer = await exchangeBootstrap(query.packet, addresses, 20, exchange);
  assert.equal(inspectResponse(answer, query.id, true), '93.184.216.34');
  assert.deepEqual(calls, addresses);
  await assert.rejects(exchangeBootstrap(query.packet, addresses.slice(0, 3), 20, exchange), /все серверы недоступны/);
  assert.equal(inspectResponse(answerFor(query.packet, [0, 0, 0, 0]), query.id), true);
});

test('live TLS-verified DoH exchanges to the four fixed IPs', { skip: !process.env.OBHOD_TEST_LIVE_DOH }, async () => {
  await Promise.all(Object.entries(BOOTSTRAP_HOSTS).map(async ([ip, host]) => {
    const query = makeQuery('example.com');
    const answer = await queryHttps(host, ip, '/dns-query', query.packet, query.id, 5000);
    assert.ok(inspectResponse(answer, query.id, true), ip);
  }));
});

test('live Control D p2 DoH keeps its filtering answer', { skip: !process.env.OBHOD_TEST_LIVE_DOH }, async () => {
  const host = 'freedns.controld.com';
  const ip = await resolveServer(host);
  const query = makeQuery('doubleclick.net');
  const answer = await queryHttps(host, ip, '/p2', query.packet, query.id);
  assert.equal(inspectResponse(answer, query.id), true);
  assert.equal(answer.readUInt16BE(6), 1);
  assert.deepEqual([...answer.subarray(-4)], [0, 0, 0, 0]);
});
