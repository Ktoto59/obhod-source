const http = require('node:http');
const net = require('node:net');
const { bootstrapAddresses } = require('../../../shared/dns');
const { resolveServer } = require('./dns-latency');

async function configureUpdaterProxy(session, getRouting) {
  const server = http.createServer((_request, response) => response.writeHead(405).end());
  server.maxConnections = 32;
  server.on('connect', async (request, client, head) => {
    client.on('error', () => client.destroy());
    const target = /^([a-z0-9.-]+):443$/i.exec(request.url);
    if (!target || net.isIP(target[1])) {
      client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    try {
      const routing = getRouting();
      const address = await resolveServer(target[1], bootstrapAddresses(routing.dnsBootstrapServers, routing.dnsBootstrap));
      if (client.destroyed) return;
      const upstream = net.connect(443, address);
      upstream.setTimeout(30000, () => upstream.destroy());
      upstream.once('error', () => client.destroy());
      upstream.once('close', () => client.destroy());
      client.once('close', () => upstream.destroy());
      upstream.once('connect', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        client.pipe(upstream).pipe(client);
      });
    } catch {
      client.end('HTTP/1.1 502 Bootstrap DoH failed\r\n\r\n');
    }
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    server.unref();
    await session.setProxy({ mode: 'fixed_servers', proxyRules: `http://127.0.0.1:${server.address().port}` });
  } catch (error) {
    server.close();
    throw error;
  }
}

module.exports = { configureUpdaterProxy };
