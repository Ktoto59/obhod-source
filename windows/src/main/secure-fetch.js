const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { Readable } = require('node:stream');
const { bootstrapAddresses } = require('../../../shared/dns');
const { resolveServer } = require('./dns-latency');

async function secureFetch(input, { signal, headers, redirect = 'follow', httpsOnly = false } = {}, routing = {}) {
  let url = new URL(input);
  const addresses = bootstrapAddresses(routing.dnsBootstrapServers, routing.dnsBootstrap);
  for (let redirects = 0; redirects <= 10; redirects++) {
    signal?.throwIfAborted();
    if (!(url.protocol === 'https:' || (!httpsOnly && url.protocol === 'http:')) || url.username || url.password) {
      throw new Error('Недопустимый URL загрузки.');
    }
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const address = await resolveServer(host, addresses);
    const client = url.protocol === 'https:' ? https : http;
    const result = await new Promise((resolve, reject) => {
      const request = client.get(url, {
        agent: false, signal, headers,
        lookup(_host, options, callback) {
          const family = net.isIP(address);
          if (options.all) callback(null, [{ address, family }]);
          else callback(null, address, family);
        }
      }, resolve);
      request.once('error', reject);
    });
    if (result.headers.location && [301, 302, 303, 307, 308].includes(result.statusCode)) {
      result.destroy();
      if (redirect !== 'follow') throw new Error('Переадресация загрузки запрещена.');
      url = new URL(result.headers.location, url);
      continue;
    }
    const body = [204, 205, 304].includes(result.statusCode) ? null : Readable.toWeb(result);
    if (!body) result.resume();
    return new Response(body, { status: result.statusCode, headers: result.headers });
  }
  throw new Error('Превышен лимит переадресаций загрузки.');
}

module.exports = { secureFetch };
