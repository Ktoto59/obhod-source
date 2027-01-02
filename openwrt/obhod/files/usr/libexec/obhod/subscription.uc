// SPDX-License-Identifier: Apache-2.0
import { readfile } from 'fs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const URL = /^https:\/\/[^[:space:]\/?#@]+([\/?][^[:space:]#]*)?$/i;
const HOURS = [1, 3, 6, 12, 24];
const FIELDS = ['server', 'serverPort', 'uuid', 'flow', 'tlsEnabled', 'realityEnabled',
    'serverName', 'insecure', 'fingerprint', 'realityPublicKey', 'realityShortId',
    'transportType', 'transportPath', 'transportHost'];

function input(path) { return json(readfile(path)); }
function tag(id) { return 'tunnel-' + replace(id, /[^a-z0-9_-]/ig, '_'); }
function uuid() { return trim(readfile('/proc/sys/kernel/random/uuid')); }
function invalid() { die('Не удалось обработать подписку VLESS. Проверьте формат ссылок.'); }
function interval(source) { return source?.url && source.autoUpdate != false ? (source.intervalHours ?? 6) * 3600 : 0; }

function validate(s) {
    let source = s.subscription;
    if (source == null) return;
    if (type(source) != 'object' || type(source.url) != 'string' ||
        length(source.url) > 4096 || !match(source.url, URL) ||
        (source.autoUpdate != null && type(source.autoUpdate) != 'bool') ||
        (source.intervalHours != null && (type(source.intervalHours) != 'int' || index(HOURS, source.intervalHours) < 0)) ||
        (source.pendingAutoGroup != null && index(['all', 'selected'], source.pendingAutoGroup) < 0) ||
        type(source.tunnelIds) != 'array' || !length(source.tunnelIds) ||
        length(source.tunnelIds) > 500 || length(uniq(source.tunnelIds)) != length(source.tunnelIds))
        invalid();
    let ids = {};
    for (let t in s.profile.tunnels) if (t.type == 'vless') ids[t.id] = true;
    for (let id in source.tunnelIds)
        if (type(id) != 'string' || !match(id, UUID) || ids[id] != true) invalid();
}

function decode(text) {
    if (match(replace(text, /%[a-f0-9]{2}/ig, ''), /%/)) invalid();
    let value = replace(text, /%([a-f0-9]{2})/ig, (_, h) => chr(int(h, 16)));
    if (index(value, chr(0)) >= 0 || match(value, /[[:cntrl:]]/)) invalid();
    return value;
}

function name80(value) {
    // Match the browser's 80 UTF-16-unit limit without cutting a UTF-8 character.
    let offset = 0, units = 0;
    while (offset < length(value) && units < 80) {
        let first = ord(value, offset);
        let size = first < 128 ? 1 : first < 224 ? 2 : first < 240 ? 3 : 4;
        if (size == 4 && units == 79) break;
        offset += size;
        units += size == 4 ? 2 : 1;
    }
    return substr(value, 0, offset);
}

function parse(line, number) {
    let url = match(line, /^vless:\/\/([^[:space:]@\/?#]+)@(\[[a-f0-9:.]+\]|[a-z0-9_.-]+)(:([0-9]+))?\/?(\?([^[:space:]#]*))?(#(.*))?$/i);
    if (!url) invalid();
    let user = decode(url[1]), port = int(url[4] || '443'), q = {};
    if (!match(user, UUID) || port < 1 || port > 65535) invalid();
    for (let param in split(url[6] || '', '&')) {
        let eq = index(param, '=');
        let key = decode(replace(eq < 0 ? param : substr(param, 0, eq), /\+/g, ' '));
        if (!(key in q)) q[key] = decode(replace(eq < 0 ? '' : substr(param, eq + 1), /\+/g, ' '));
    }
    let security = q.security || 'none', transport = q.type || 'none';
    if (index(['none', 'tls', 'reality'], security) < 0 ||
        index(['tcp', 'none', 'ws', 'grpc', 'http'], transport) < 0 ||
        (security == 'reality' && !trim(q.pbk || ''))) invalid();
    return {
        type: 'vless', name: name80(trim(decode(url[8] || '')) || 'Сервер ' + number),
        server: url[2], serverPort: port, uuid: user, flow: trim(q.flow || ''),
        tlsEnabled: security != 'none', realityEnabled: security == 'reality',
        serverName: trim(q.sni || url[2]), insecure: index(['1', 'true'], lc(q.allowInsecure || q.insecure || '')) >= 0,
        fingerprint: trim(q.fp || 'chrome'), realityPublicKey: trim(q.pbk || ''), realityShortId: trim(q.sid || ''),
        transportType: transport == 'tcp' ? 'none' : transport,
        transportPath: trim(q.path || q.serviceName || ''), transportHost: trim(q.host || ''),
        username: '', password: '', method: 'chacha20-ietf-poly1305', obfsType: 'none', obfsPassword: '',
        upMbps: 0, downMbps: 0, congestionControl: 'cubic', udpRelayMode: 'native', zeroRttHandshake: false,
        idleSessionCheckInterval: '30s', idleSessionTimeout: '30s', minIdleSession: 0
    };
}

function signature(t) { return sprintf('%J', map(FIELDS, field => t[field])); }
function trimBody(text) { return trim(substr(text, 0, 3) == '\xef\xbb\xbf' ? substr(text, 3) : text); }
function feed(path) {
    let body = trimBody(readfile(path) || '');
    if (length(body) > 131072) invalid();
    if (length(body) && match(body, /^[a-z0-9+\/_=[:space:]-]+$/i)) {
        let encoded = replace(replace(replace(body, /[[:space:]]/g, ''), /-/g, '+'), /_/g, '/');
        if (length(encoded) % 4 == 1) invalid();
        while (length(encoded) % 4) encoded += '=';
        body = trimBody(b64dec(encoded) || '');
    }
    let rows = [], seen = {}, number = 0, count = 0;
    for (let raw in split(body, '\n')) {
        let line = trim(raw);
        number++;
        if (!length(line) || substr(line, 0, 1) == '#') continue;
        if (++count > 500) invalid();
        let row = parse(line, number), key = signature(row);
        if (!(key in seen)) { seen[key] = true; push(rows, row); }
    }
    if (!length(rows)) invalid();
    return rows;
}

function outbound(t) {
    let out = { type: 'vless', tag: tag(t.id), server: t.server, server_port: t.serverPort,
        uuid: t.uuid, domain_resolver: { server: 'bootstrap-dns', strategy: 'ipv4_only' } };
    if (t.flow) out.flow = t.flow;
    if (t.tlsEnabled) {
        out.tls = { enabled: true, server_name: t.serverName || t.server, insecure: t.insecure };
        if (t.fingerprint) out.tls.utls = { enabled: true, fingerprint: t.fingerprint };
        if (t.realityEnabled) out.tls.reality = { enabled: true, public_key: t.realityPublicKey, short_id: t.realityShortId };
    }
    if (t.transportType == 'ws') {
        out.transport = { type: 'ws', path: t.transportPath || '/' };
        if (t.transportHost) out.transport.headers = { Host: t.transportHost };
    }
    if (t.transportType == 'grpc') out.transport = { type: 'grpc', service_name: t.transportPath };
    if (t.transportType == 'http')
        out.transport = { type: 'http', path: t.transportPath || '/', host: t.transportHost ? [t.transportHost] : [] };
    return out;
}

function retarget(config, from, to) {
    if (from == to) return;
    for (let rule in config.route.rules) if (rule.outbound == from) rule.outbound = to;
    for (let rule in config.route.rule_set || []) if (rule.download_detour == from) rule.download_detour = to;
    for (let server in config.dns.servers) if (server.detour == from) server.detour = to;
}

function reconcile(s, rows) {
    let source = s.subscription, route = s.profile.routing, config = s.config;
    let old = {}, oldTags = {}, oldByKey = {}, oldByName = {}, peerNames = {}, newNames = {}, used = {};
    for (let t in s.profile.tunnels) {
        if (index(source.tunnelIds, t.id) < 0) continue;
        old[t.id] = t;
        oldTags[tag(t.id)] = true;
        oldByKey[signature(t)] = t;
        oldByName[t.name] = t;
        peerNames[t.name] = (peerNames[t.name] || 0) + 1;
    }
    for (let t in rows) newNames[t.name] = (newNames[t.name] || 0) + 1;
    for (let t in rows) {
        let same = oldByKey[signature(t)];
        if (same && !(same.id in used)) { t.id = same.id; used[t.id] = true; }
    }
    for (let t in rows) {
        if (t.id) continue;
        if (peerNames[t.name] == 1 && newNames[t.name] == 1) {
            let same = oldByName[t.name];
            if (!(same.id in used)) { t.id = same.id; used[t.id] = true; }
        }
        if (!t.id) t.id = uuid();
    }
    let before = route.failoverEnabled ? 'proxy' : tag(route.activeTunnelId);
    let autoGroup = route.failoverEnabled || source.pendingAutoGroup != null;
    let selectAll = source.pendingAutoGroup == 'all' || (route.failoverEnabled &&
        !length(filter(source.tunnelIds, id => index(route.failoverTunnelIds, id) < 0)));
    let selected = filter(route.failoverTunnelIds, id => !(id in old) || id in used);
    let removed = length(route.failoverTunnelIds) - length(selected);
    if (s.backend == 'native' && ((route.activeTunnelId in old && !(route.activeTunnelId in used)) ||
        (route.failoverEnabled && removed))) exit(4);
    for (let t in rows) {
        if (!selectAll && !removed) break;
        if (!(t.id in old)) { push(selected, t.id); removed = max(0, removed - 1); }
    }
    if (route.activeTunnelId in old && !(route.activeTunnelId in used))
        route.activeTunnelId = rows[0].id;
    if (autoGroup) {
        for (let t in rows) {
            if (length(selected) >= 2) break;
            if (index(selected, t.id) < 0) push(selected, t.id);
        }
        route.failoverEnabled = length(selected) >= 2;
        if (route.failoverEnabled) delete source.pendingAutoGroup;
        else {
            source.pendingAutoGroup = selectAll ? 'all' : 'selected';
            route.activeTunnelId = selected[0] || route.activeTunnelId;
        }
    }
    route.failoverTunnelIds = selected;
    // Keep the order of existing IDs to avoid rewriting an unchanged profile
    // merely because the provider reordered its response.
    let byId = {};
    for (let t in rows) byId[t.id] = t;
    let ordered = filter(map(source.tunnelIds, id => byId[id]), t => t != null);
    for (let t in rows) if (!(t.id in old)) push(ordered, t);
    let tunnels = [];
    for (let t in s.profile.tunnels) {
        if (!(t.id in old)) push(tunnels, t);
        else if (t.id in byId) push(tunnels, byId[t.id]);
    }
    for (let t in ordered) if (!(t.id in old)) push(tunnels, t);
    s.profile.tunnels = tunnels;
    source.tunnelIds = map(ordered, t => t.id);

    let wanted = route.failoverEnabled ? selected : [route.activeTunnelId];
    let group = filter(config.outbounds, o => o.type == 'urltest' && o.tag == 'proxy')[0];
    let newOut = [];
    // Keep an unchanged outbound, including settings written by older LuCI
    // generators. Rebuild only a changed connection. New members precede the group.
    for (let out in config.outbounds) {
        if (group && out.tag == group.tag) continue;
        if (!(out.tag in oldTags)) { push(newOut, out); continue; }
        for (let id in wanted) if (tag(id) == out.tag && id in byId) {
            push(newOut, signature(old[id]) == signature(byId[id]) ? out : outbound(byId[id]));
            break;
        }
    }
    let present = map(newOut, o => o.tag);
    for (let id in wanted) if (id in byId && index(present, tag(id)) < 0) push(newOut, outbound(byId[id]));
    if (route.failoverEnabled) {
        group ??= { type: 'urltest', tag: 'proxy', url: route.testUrl, interval: route.failoverInterval,
            tolerance: route.failoverTolerance, idle_timeout: '24h', interrupt_exist_connections: false };
        group.outbounds = map(selected, tag);
        push(newOut, group);
    }
    config.outbounds = newOut;
    config.endpoints = filter(config.endpoints || [], e => index(map(wanted, tag), e.tag) >= 0);
    retarget(config, before, route.failoverEnabled ? 'proxy' : tag(route.activeTunnelId));
    return s;
}

if (ARGV[0] == 'validate') { validate(input(ARGV[1])); exit(0); }
if (ARGV[0] == 'interval') {
    let data = readfile(ARGV[1]);
    print(data ? interval(json(data).subscription) : 0, '\n');
    exit(0);
}
if (ARGV[0] == 'stamp') {
    let saved = input(ARGV[1]);
    if (ARGV[2]) {
        let previous = readfile(ARGV[2]);
        let before = previous ? json(previous).subscription : null, after = saved.subscription;
        if (before?.url == after?.url && before?.pendingAutoGroup == after?.pendingAutoGroup &&
            (before?.autoUpdate ?? true) == (after?.autoUpdate ?? true) &&
            (before?.intervalHours ?? 6) == (after?.intervalHours ?? 6) &&
            sprintf('%J', before?.tunnelIds) == sprintf('%J', after?.tunnelIds)) exit(3);
    }
    saved.subscriptionRevision = uuid();
    printf('%J\n', saved);
    exit(0);
}
if (ARGV[0] == 'parse') {
    let rows = feed(ARGV[1]);
    for (let t in rows) t.id = uuid();
    printf('%J\n', { ok: true, tunnels: rows });
    exit(0);
}
if (ARGV[0] == 'refresh') {
    let saved = input(ARGV[1]);
    validate(saved);
    if (!saved.subscription) die('Сначала сохраните подписку VLESS.');
    printf('%J\n', reconcile(saved, feed(ARGV[2])));
    exit(0);
}
if (ARGV[0] == 'check') {
    let saved = input(ARGV[1]);
    let managed = filter(saved.profile.tunnels, t => index(saved.subscription.tunnelIds, t.id) >= 0);
    // A check-only graph validates every managed tunnel, including unselected
    // ones, without depending on version-specific runtime TUN and DNS options.
    printf('%J\n', { outbounds: map(managed, outbound), dns: { servers: [{ type: 'local', tag: 'bootstrap-dns' }] } });
    exit(0);
}
die('Неизвестное действие подписки.');
