const BOOTSTRAP_HOSTS = Object.freeze({
  '1.1.1.1': 'cloudflare-dns.com',
  '1.0.0.1': 'cloudflare-dns.com',
  '8.8.8.8': 'dns.google',
  '8.8.4.4': 'dns.google'
});
const BOOTSTRAP_DEFAULTS = Object.freeze(Object.keys(BOOTSTRAP_HOSTS));
const LEGACY_DOH = Object.freeze({
  ...Object.fromEntries(BOOTSTRAP_DEFAULTS.map(ip => [ip, [BOOTSTRAP_HOSTS[ip], '/dns-query']])),
  'dns.google': ['dns.google', '/dns-query'],
  '9.9.9.9': ['dns.quad9.net', '/dns-query'],
  '9.9.9.10': ['dns10.quad9.net', '/dns-query'],
  '94.140.14.14': ['dns.adguard-dns.com', '/dns-query'],
  '76.76.2.0': ['freedns.controld.com', '/p0'],
  '76.76.2.2': ['freedns.controld.com', '/p2']
});

function legacyDoH(address) {
  return Object.hasOwn(LEGACY_DOH, address) ? LEGACY_DOH[address] : ['cloudflare-dns.com', '/dns-query'];
}

function bootstrapAddresses(value, legacy) {
  if (value != null && !Array.isArray(value) && typeof value !== 'string') {
    throw new Error('Bootstrap DoH: укажите IP-адреса Cloudflare или Google.');
  }
  const entries = Array.isArray(value) ? value : String(value || '').split(/[\s,]+/);
  const addresses = [...new Set(entries.map(address => String(address).trim()).filter(Boolean))];
  if (!addresses.length) {
    const preferred = BOOTSTRAP_DEFAULTS.includes(legacy) ? [legacy] : [];
    return [...new Set([...preferred, ...BOOTSTRAP_DEFAULTS])];
  }
  if (addresses.some(address => !BOOTSTRAP_DEFAULTS.includes(address))) {
    throw new Error('Bootstrap DoH: укажите 1.1.1.1, 1.0.0.1, 8.8.8.8 или 8.8.4.4.');
  }
  return addresses;
}

function pinnedDoH(tag, address, detour) {
  const host = BOOTSTRAP_HOSTS[address];
  return {
    type: 'https', tag, server: address, server_port: 443, path: '/dns-query',
    tls: { enabled: true, server_name: host }, headers: { Host: host },
    ...(detour ? { detour } : {})
  };
}

module.exports = { BOOTSTRAP_DEFAULTS, BOOTSTRAP_HOSTS, bootstrapAddresses, legacyDoH, pinnedDoH };
