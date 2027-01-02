// SPDX-License-Identifier: Apache-2.0
// Upgrade the runtime graph too, without rewriting saved profiles or FakeIP.
import { readfile, writefile, unlink } from 'fs';
let root = (ARGV[1] || '/var/run/obhod') + '/';
let config = json(readfile(root + 'config.json'));
let file = root + 'dns-pool-filter.json';
unlink(file);
let fake = filter(config.dns.servers || [], s => s.type == 'fakeip')[0];
if (!fake) die('Missing native FakeIP store');
let leaves = [
    { tag: 'dns-filter-real-in', port: 12065, server: 'proxy-dns' },
    { tag: 'dns-filter-fake-in', port: 12066, server: fake.tag }
];
// sing-box 1.13 tests an address-bearing rule set against DNS responses
// and skips it altogether for TXT/MX. Ask its live matcher about the name
// before selecting either resolver. An empty hosts transport supplies no IP.
let checkTag = 'dns-filter-match-in', emptyTag = 'dns-filter-empty';
let selectors = filter(config.dns.rules || [], r => (r.server == fake.tag ||
    r.server == 'filtered-fake-dns') && (r.rule_set || r.domain_suffix));
let classify = length(filter(selectors, r => length(r.rule_set || []))) > 0;
let pool = { mode: 'filtered-fakeip', port: 1156, servers: [12065, 12066] };
if (classify) {
    if (config.dns.final != 'direct-dns') die('Unexpected default DNS resolver');
    // Keep a previously valid user proxy port usable after an upgrade.
    let alternate = length(filter(config.inbounds, i => index([12071, 12072], i.listen_port) >= 0 &&
        i.tag != checkTag && i.tag != 'dns-filter-direct-in'));
    pool.matchPort = alternate ? 12073 : 12071;
    push(leaves, { tag: checkTag, port: pool.matchPort });
    push(leaves, { tag: 'dns-filter-direct-in', port: pool.matchPort + 1, server: 'direct-dns' });
    let empty = filter(config.dns.servers, s => s.tag == emptyTag)[0];
    if (empty) {
        if (empty.type != 'hosts' || length(empty.path || []) != 1 ||
            empty.path[0] != '/dev/null' || empty.predefined) die('Invalid DNS match transport');
    } else {
        push(config.dns.servers, { type: 'hosts', tag: emptyTag, path: ['/dev/null'] });
    }
    pool.ipv6 = !!fake.inet6_range;
}
for (let leaf in leaves) {
    let inbound = filter(config.inbounds, i => i.tag == leaf.tag)[0];
    if (inbound) {
        if (inbound.type != 'direct' || inbound.listen != '127.0.0.1' || inbound.listen_port != leaf.port ||
            length(filter(config.inbounds, i => i.listen_port == leaf.port)) != 1)
            die('Invalid DNS filter listener');
    } else {
        if (length(filter(config.inbounds, i => i.listen_port == leaf.port))) die('DNS filter port is occupied');
        push(config.inbounds, { type: 'direct', tag: leaf.tag, listen: '127.0.0.1', listen_port: leaf.port });
    }
}
let gateway = filter(config.dns.servers, s => s.tag == 'filtered-fake-dns')[0];
if (gateway) {
    if (gateway.type != 'udp' || gateway.server != '127.0.0.1' || gateway.server_port != 1156 || gateway.detour)
        die('Invalid DNS filter gateway');
} else {
    if (length(filter(config.inbounds, i => i.listen_port == 1156))) die('DNS filter port is occupied');
    push(config.dns.servers, { type: 'udp', tag: 'filtered-fake-dns', server: '127.0.0.1', server_port: 1156 });
}
for (let rule in config.dns.rules) if (rule.server == fake.tag && (rule.domain_suffix || rule.rule_set)) {
    rule.server = 'filtered-fake-dns';
    rule.disable_cache = true;
}
// Rebuild only our loopback dispatch to make repeated preparation idempotent.
let tags = map(leaves, l => l.tag);
config.dns.rules = filter(config.dns.rules, r => !length(filter(r.inbound || [], tag => index(tags, tag) >= 0)));
config.route.rules = filter(config.route.rules, r => !length(filter(r.inbound || [], tag => index(tags, tag) >= 0)));
if (classify) {
    // Limit the extra local decision to client DNS. Keep bootstrap, pool
    // leaves, explicit internal lookups and the offline health check intact.
    let clients = ['tun-in', 'dns-in'];
    let health = [], other = [], checks = [];
    for (let rule in config.dns.rules) {
        if (rule.server == 'filtered-fake-dns' && sprintf('%J', rule.inbound) == sprintf('%J', clients)) continue;
        if (index(rule.domain || [], 'fakeip-check.obhod.example.com') >= 0) push(health, rule);
        else push(other, rule);
    }
    for (let selector in selectors) {
        let check = { inbound: [checkTag], action: 'route', server: emptyTag, disable_cache: true };
        if (selector.rule_set) check.rule_set = selector.rule_set;
        if (selector.domain_suffix) check.domain_suffix = selector.domain_suffix;
        push(checks, check);
    }
    // Only this exact local response permits a direct lookup. A refused,
    // malformed or missing decision is never permission to use the WAN.
    push(checks, { inbound: [checkTag], action: 'predefined', rcode: 'NOERROR',
        answer: ['. 1 IN A 192.0.2.63'] });
    config.dns.rules = [...checks, ...health, { inbound: clients, action: 'route',
        server: 'filtered-fake-dns', disable_cache: true }, ...other];
}
for (let i = length(leaves) - 1; i >= 0; i--) {
    let leaf = leaves[i];
    if (leaf.tag == checkTag) continue;
    let dispatch = { inbound: [leaf.tag], action: 'route', server: leaf.server };
    if (classify && leaf.server != 'direct-dns' && selectors[0].rewrite_ttl != null)
        dispatch.rewrite_ttl = selectors[0].rewrite_ttl;
    splice(config.dns.rules, 0, 0, dispatch);
    // Never extend the upstream TTL for the policy check itself. A zero-TTL
    // answer may become a block immediately, even for an existing mapping.
    if (classify && leaf.server == 'proxy-dns')
        splice(config.dns.rules, 0, 0, { inbound: [leaf.tag], query_type: ['A', 'AAAA'],
            action: 'route', server: leaf.server });
}
splice(config.route.rules, 0, 0, { inbound: tags, action: 'hijack-dns' });
if (!writefile(root + 'config.json', sprintf('%J\n', config))) die('Cannot write DNS filtering graph');
if (!writefile(file, sprintf('%J\n', pool)))
    die('Cannot write DNS filtering helper');
