const net = require('node:net');
const { bootstrapAddresses } = require('../../../shared/dns');
const { dnsFailure, exchangeBootstrap } = require('./dns-latency');

async function listenBootstrap(routing, onError, onRecovery) {
  const addresses = bootstrapAddresses(routing.dnsBootstrapServers, routing.dnsBootstrap);
  const sockets = new Set();
  let active = 0;
  let failed = false;
  const server = net.createServer(async socket => {
    sockets.add(socket);
    socket.setTimeout(10000, () => socket.destroy());
    socket.once('close', () => sockets.delete(socket));
    let pending = Buffer.alloc(0);
    try {
      for await (const chunk of socket) {
        pending = Buffer.concat([pending, chunk]);
        while (pending.length >= 2) {
          const size = pending.readUInt16BE(0);
          if (size < 17 || size > 4096) return;
          if (pending.length < size + 2) break;
          const query = pending.subarray(2, size + 2);
          pending = pending.subarray(size + 2);
          let answer;
          try {
            if (active >= 64) throw new Error('Превышен лимит запросов Bootstrap DoH.');
            active++;
            try { answer = await exchangeBootstrap(query, addresses, 950); }
            finally { active--; }
            if (failed) {
              failed = false;
              onRecovery?.();
            }
          } catch (error) {
            if (!failed) onError(error.message);
            failed = true;
            answer = dnsFailure(query);
          }
          const frame = Buffer.alloc(2);
          frame.writeUInt16BE(answer.length);
          socket.write(Buffer.concat([frame, answer]));
        }
      }
    } catch {
      // The core may cancel or close its connection during a DNS exchange.
    } finally { socket.destroy(); }
  });
  server.maxConnections = 64;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return {
    port: server.address().port,
    close() {
      server.close();
      for (const socket of sockets) socket.destroy();
    }
  };
}

module.exports = { listenBootstrap };
