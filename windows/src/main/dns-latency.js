const crypto = require('node:crypto');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { BOOTSTRAP_HOSTS, bootstrapAddresses } = require('../../../shared/dns');

function makeQuery(name = 'example.com') {
  const id = crypto.randomInt(0, 0x10000);
  const labels = String(name).replace(/\.$/, '').split('.');
  const question = Buffer.concat([
    ...labels.map((label) => {
      const value = Buffer.from(label, 'ascii');
      if (!/^[a-z0-9_-]{1,63}$/i.test(label)) throw new Error('Некорректное имя DNS.');
      return Buffer.concat([Buffer.from([value.length]), value]);
    }),
    Buffer.from([0, 0, 1, 0, 1])
  ]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  return { id, packet: Buffer.concat([header, question]) };
}

function skipName(packet, offset) {
  while (offset < packet.length) {
    const length = packet[offset];
    if ((length & 0xc0) === 0xc0) return offset + 2;
    offset += 1;
    if (length === 0) return offset;
    offset += length;
  }
  throw new Error('DNS-сервер вернул повреждённый ответ.');
}

function dnsFailure(query) {
  const end = skipName(query, 12) + 4;
  const answer = Buffer.from(query.subarray(0, end));
  answer.writeUInt16BE(0x8182, 2);
  answer.fill(0, 6, 12);
  return answer;
}

function inspectResponse(packet, id, findAddress = false) {
  if (!Buffer.isBuffer(packet) || packet.length < 12 || packet.readUInt16BE(0) !== id) {
    throw new Error('DNS-сервер вернул некорректный ответ.');
  }
  if ((packet.readUInt16BE(2) & 0x8000) === 0) throw new Error('Полученный пакет не является DNS-ответом.');
  const rcode = packet.readUInt16BE(2) & 0x000f;
  if (rcode !== 0) throw new Error(`DNS-сервер вернул ошибку ${rcode}.`);
  let offset = 12;
  let firstAddress;
  const questions = packet.readUInt16BE(4);
  const answers = packet.readUInt16BE(6);
  for (let index = 0; index < questions; index += 1) offset = skipName(packet, offset) + 4;
  for (let index = 0; index < answers; index += 1) {
    offset = skipName(packet, offset);
    if (offset + 10 > packet.length) throw new Error('DNS-сервер вернул повреждённый ответ.');
    const type = packet.readUInt16BE(offset);
    const size = packet.readUInt16BE(offset + 8);
    offset += 10;
    if (offset + size > packet.length) throw new Error('DNS-сервер вернул повреждённый ответ.');
    if (findAddress && type === 1 && size === 4 && offset + 4 <= packet.length) {
      const address = [...packet.subarray(offset, offset + 4)].join('.');
      if (address === '0.0.0.0' || address.startsWith('127.')) throw new Error('Bootstrap DoH вернул непригодный адрес.');
      firstAddress ||= address;
    }
    offset += size;
  }
  if (firstAddress) return firstAddress;
  if (findAddress) throw new Error('Bootstrap DoH не вернул IPv4-адрес сервера.');
  return true;
}

function withTimeout(timeout, reject, cleanup) {
  return setTimeout(() => {
    cleanup();
    reject(new Error(`DNS-сервер не ответил за ${timeout / 1000} с.`));
  }, timeout);
}

function queryStream(connect, packet, id, timeout = 5000) {
  return new Promise((resolve, reject) => {
    const socket = connect();
    const chunks = [];
    let total = 0;
    const timer = withTimeout(timeout, reject, () => socket.destroy());
    const fail = (error) => { clearTimeout(timer); socket.destroy(); reject(error); };
    socket.once('error', fail);
    socket.once('secureConnect', () => send());
    socket.once('end', () => fail(new Error('DoT-сервер закрыл соединение.')));
    socket.on('data', (chunk) => {
      chunks.push(chunk); total += chunk.length;
      if (total < 2) return;
      const response = Buffer.concat(chunks, total);
      const size = response.readUInt16BE(0);
      if (response.length < size + 2) return;
      clearTimeout(timer);
      socket.destroy();
      try { inspectResponse(response.subarray(2, size + 2), id); resolve(response.subarray(2, size + 2)); } catch (error) { reject(error); }
    });
    let sent = false;
    function send() {
      if (sent) return;
      sent = true;
      const length = Buffer.alloc(2);
      length.writeUInt16BE(packet.length);
      socket.write(Buffer.concat([length, packet]));
    }
  });
}

function queryHttps(host, address, path, packet, id, timeout = 5000, port = 443) {
  return new Promise((resolve, reject) => {
    const authority = net.isIP(host) === 6 ? `[${host}]` : host;
    const request = https.request({
      hostname: address, servername: net.isIP(host) ? '' : host, port, path,
      method: 'POST', agent: false, rejectUnauthorized: true,
      signal: AbortSignal.timeout(timeout),
      headers: {
        Host: port === 443 ? authority : `${authority}:${port}`,
        'content-type': 'application/dns-message', accept: 'application/dns-message', 'content-length': packet.length
      }
    }, (response) => {
      if (response.statusCode !== 200 || !/^application\/dns-message(?:;|$)/i.test(response.headers['content-type'] || '')) {
        request.destroy(new Error(`Некорректный DoH-ответ (HTTP ${response.statusCode}).`));
        return;
      }
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 65535) request.destroy(new Error('Слишком большой DoH-ответ.'));
        else chunks.push(chunk);
      });
      response.once('error', reject);
      response.once('end', () => {
        const answer = Buffer.concat(chunks);
        try {
          if (answer.length < 12 || answer.readUInt16BE(0) !== id ||
              (answer[2] & 0xfa) !== (0x80 | (packet[2] & 0x78)) || answer.readUInt16BE(4) !== 1) {
            throw new Error('Некорректный DNS-ответ.');
          }
          const end = skipName(answer, 12), queryEnd = skipName(packet, 12);
          if (answer.subarray(12, end).toString('latin1').toLowerCase() !== packet.subarray(12, queryEnd).toString('latin1').toLowerCase() ||
              !answer.subarray(end, end + 4).equals(packet.subarray(queryEnd, queryEnd + 4))) {
            throw new Error('Некорректный DNS-ответ.');
          }
          resolve(answer);
        } catch (error) { reject(error); }
      });
    });
    request.once('error', reject);
    request.end(packet);
  });
}

async function exchangeBootstrap(packet, addresses, timeout = 1400, exchange = queryHttps) {
  const id = packet.readUInt16BE(0);
  const questionEnd = skipName(packet, 12);
  const queryType = packet.readUInt16BE(questionEnd);
  const errors = [];
  for (const address of addresses) {
    try {
      const answer = await exchange(BOOTSTRAP_HOSTS[address], address, '/dns-query', packet, id, timeout);
      const code = answer[3] & 15;
      if (code === 3 || (!code && !answer.readUInt16BE(6))) return answer;
      inspectResponse(answer, id, queryType === 1);
      if (queryType === 28) {
        let offset = skipName(answer, 12) + 4;
        for (let index = 0; index < answer.readUInt16BE(6); index++) {
          offset = skipName(answer, offset);
          const size = answer.readUInt16BE(offset + 8);
          if (answer.readUInt16BE(offset) === 28 && size === 16) {
            const ip = answer.subarray(offset + 10, offset + 26);
            const invalid = ip.subarray(0, 15).every(byte => byte === 0) && ip[15] <= 1;
            const mapped = ip.subarray(0, 10).every(byte => byte === 0) && ip[10] === 255 && ip[11] === 255;
            if (invalid || (mapped && (ip.readUInt32BE(12) === 0 || ip[12] === 127))) {
              throw new Error('Bootstrap DoH вернул непригодный IPv6-адрес.');
            }
          }
          offset += 10 + size;
        }
      }
      return answer;
    } catch (error) { errors.push(`${address}: ${error.code || error.message}`); }
  }
  throw new Error(`Bootstrap DoH: все серверы недоступны или вернули непригодный адрес (${errors.join(', ')}).`);
}

async function resolveServer(server, addresses = bootstrapAddresses()) {
  if (net.isIP(server)) {
    if (['0.0.0.0', '::'].includes(server)) throw new Error('Укажите IP-адрес DNS-сервера.');
    return server;
  }
  const query = makeQuery(server);
  const response = await exchangeBootstrap(query.packet, addresses);
  return inspectResponse(response, query.id, true);
}

async function testDnsLatency(input = {}, options = {}) {
  const protocol = input.protocol || 'tls';
  if (!['tls', 'https'].includes(protocol)) throw new Error('Для проверки выберите DoH или DoT.');
  const server = String(input.server || '').trim();
  const path = String(input.path || '/dns-query').trim();
  const timeout = Number(options.timeout || 5000);
  if (!server) throw new Error('Укажите DNS-сервер.');
  if (protocol === 'https' && !path.startsWith('/')) throw new Error('Путь DoH должен начинаться с /.');
  const pinned = protocol === 'https' && path === '/dns-query' && Object.hasOwn(BOOTSTRAP_HOSTS, server)
    ? BOOTSTRAP_HOSTS[server] : server;
  const address = await resolveServer(server, bootstrapAddresses(input.bootstrapServers, input.bootstrap));
  const query = makeQuery(options.domain || 'example.com');
  const startedAt = process.hrtime.bigint();
  if (protocol === 'tls') {
    await queryStream(() => tls.connect({
      host: address, port: options.port || 853,
      servername: net.isIP(server) ? undefined : server, rejectUnauthorized: true,
      checkServerIdentity: (_, certificate) => tls.checkServerIdentity(server, certificate)
    }), query.packet, query.id, timeout);
  }
  if (protocol === 'https') {
    const answer = await queryHttps(pinned, address, path, query.packet, query.id, timeout, options.port || 443);
    inspectResponse(answer, query.id);
  }
  return { latency: Math.max(1, Math.round(Number(process.hrtime.bigint() - startedAt) / 1e6)), address, protocol };
}

module.exports = { dnsFailure, exchangeBootstrap, inspectResponse, makeQuery, queryHttps, resolveServer, testDnsLatency };
