// SPDX-License-Identifier: Apache-2.0
import { readfile, lsdir, stdin, stat } from 'fs';
let mode = ARGV[0];
if (mode == 'native-logs') {
    let status = json(stdin.read('all') || '{}'), lines = [];
    for (let item in status.events || [])
        push(lines, item.time + ' [' + item.level + '] ' + item.message);
    printf('%J\n', { text: join('\n', lines) });
    exit(0);
}
function nativeRoute(status, saved) {
    let confirmed = status.pending ? readfile('/etc/obhod/native-confirmed.json') : null;
    let settings = confirmed ? json(confirmed) : (saved || json(readfile('/etc/obhod/settings.json') || '{}'));
    let group = status.groups?.['obhod-auto'] || status.groups?.['obhod-manual'];
    let id = group?.selected || settings.profile?.routing?.activeTunnelId;
    let tunnel = filter(settings.profile?.tunnels || [], t => t.id == id)[0];
    let delay = group?.delayMs?.[id], checked = group?.checkedAt || 0;
    return { name: tunnel?.name || '', delay, checkedAt: checked, receivedAt: time(),
        maxAge: 900, known: !!checked, ok: delay > 0, passiveGroup: !!status.groups?.['obhod-auto'],
        probeOk: delay > 0, diagnostic: true };
}
if (mode == 'native') {
    printf('%J\n', nativeRoute(json(stdin.read('all') || '{}')));
    exit(0);
}

function statusText(path) {
    // Match command substitution in the RPC shell, including multiline errors.
    return replace(readfile(path) || '', /\n+$/, '');
}
function routeValue(value) {
    return value == null ? '' : '' + value;
}
function statusObject(path) {
    try {
        let value = json(readfile(path) || '{}');
        if (type(value) == 'object') return value;
    } catch (_) {}
    return {};
}
if (mode == 'status') {
    let result = json(stdin.read('all'));
    let run = ARGV[1];
    let settings = statusObject(ARGV[3]);
    result.configured = (stat(ARGV[3])?.size || 0) > 0;
    result.nativeRevision = routeValue(settings.nativeRevision);
    result.nativePending = routeValue(settings.nativePending);
    result.subscriptionRevision = routeValue(settings.subscriptionRevision);
    result.subscriptionPending = stat(run + '/subscription-pending')?.type == 'file';
    result.wireguard = index(result.version, 'with_wireguard') >= 0;
    result.version = split(result.version, '\n')[0] || '';
    result.dnsPoolReady = result.backend == 'native' || stat('/usr/lib/ucode/socket.so')?.type == 'file';
    result.coreBusy = lsdir('/var/lock/obhod-core.lock') != null;
    result.updateBusy = lsdir('/var/lock/obhod-update.lock') != null;
    result.obhodVersion = statusText('/usr/share/obhod/version');
    let release = statusObject(run + '/update-release.json');
    result.availableVersion = routeValue(release.version);
    result.updateAvailable = result.availableVersion != result.obhodVersion && routeValue(release.available) == 'true';
    result.error = statusText(run + '/error');
    if (!result.error && stat(run + '/ready')?.type == 'file')
        result.error = statusText(run + '/bootstrap-error');
    let files = {
        coreAction: 'core-action', coreState: 'core-state', coreMessage: 'core-message',
        updateState: 'update-state', updateMessage: 'update-message',
        jobState: 'job-state', jobAction: 'job-action', jobMessage: 'job-message',
        subscriptionState: 'subscription-state', subscriptionMessage: 'subscription-message',
        subscriptionChecked: 'subscription-checked', subscriptionNext: 'subscription-next'
    };
    for (let field, file in files)
        result[field] = statusText(ARGV[1] + '/' + file);
    // One snapshot per reply. An absent or incomplete optional telemetry
    // file must not prevent a caller from observing the service state.
    let current = {}, nested = false;
    try {
        if (result.backend == 'native') {
            current = nativeRoute(json(result.nativeStatus || '{}'), settings);
        } else {
            let data = json(readfile(ARGV[1] + '/telemetry.json') || '{}');
            nested = type(data?.route) == 'object';
            current = nested ? data.route : data;
            if (!current?.name) {
                // A fixed route is known without probing. Never infer which
                // group member is active from the editable configuration.
                let active = json(readfile(ARGV[1] + '/active-route.json') || '{}').profile;
                if (active?.routing?.activeTunnelId && !active.routing.failoverEnabled)
                    current.name = filter(active.tunnels || [], t => t.id == active.routing.activeTunnelId)[0]?.name;
            }
        }
    } catch (_) {
        current = {};
    }
    result.routeName = routeValue(current?.name);
    result.routeDelay = routeValue(current?.delay);
    result.routeCheckedAt = routeValue(current?.checkedAt);
    result.routeReceivedAt = routeValue(current?.receivedAt);
    result.routeDiagnosedAt = routeValue(current?.diagnosedAt);
    result.routeMaxAge = routeValue(current?.maxAge);
    result.routeFailedAt = routeValue(current?.failedAt);
    result.routeHistoryUnavailable = routeValue(current?.historyUnavailable) == 'true';
    if (nested) {
        result.routeKnown = length(result.routeCheckedAt + result.routeFailedAt) > 0;
        result.routeOk = int(result.routeDelay || '0') > 0 &&
            int(result.routeFailedAt || '0') <= int(result.routeCheckedAt || '0');
    } else {
        result.routeKnown = routeValue(current?.known) == 'true';
        result.routeOk = routeValue(current?.ok) == 'true';
    }
    result.routeStaleMinutes = statusText(ARGV[2]);
    // Keep the earlier busy sample and also catch work started during the read.
    result.jobBusy = result.jobBusy || lsdir('/var/lock/obhod-job.lock') != null;
    result.applyBusy = result.applyBusy || statusText('/var/lock/obhod-apply.lock/kind') == 'apply';
    printf('%J\n', result);
    exit(0);
}
if (mode == 'interfaces') {
    let network = json(readfile(ARGV[1]) || '{}'), devices = [];
    for (let name in lsdir('/sys/class/net') || []) {
        if (name == 'lo' || name == 'obhod-tun' || !match(name, /^[a-zA-Z0-9_.-]{1,15}$/)) continue;
        let labels = [], addresses = [];
        for (let iface in network.interface || []) {
            if (iface.device != name && iface.l3_device != name) continue;
            push(labels, iface.interface);
            for (let address in iface['ipv4-address'] || []) push(addresses, address.address);
        }
        push(devices, { name, label: (length(labels) ? join(', ', labels) + ' · ' : '') + name + (length(addresses) ? ' · ' + join(', ', addresses) : ''), up: trim(readfile('/sys/class/net/' + name + '/operstate') || '') == 'up' });
    }
    printf('%J\n', { devices });
    exit(0);
}
if (mode == 'snapshot') {
    let profile = json(readfile(ARGV[1])).profile;
    let policy = profile.routing || {};
    printf('%J\n', { profile: { tunnels: map(profile.tunnels, t => ({ id: t.id, name: t.name })),
        routing: { activeTunnelId: policy.activeTunnelId, failoverEnabled: policy.failoverEnabled,
            failoverInterval: policy.failoverInterval } } });
    exit(0);
}
let settings = json(readfile('/var/run/obhod/active-route.json') || readfile('/etc/obhod/settings.json'));
let routing = settings.profile.routing;
let tag = 'tunnel-' + replace(routing.activeTunnelId || '', /[^a-z0-9_-]/gi, '_');
let proxies = json(readfile(ARGV[1]) || '{}').proxies || {};
if (routing.failoverEnabled) tag = proxies.proxy?.now || '';
if (!match(tag, /^tunnel-[a-zA-Z0-9_-]+$/)) tag = '';
if (mode == 'tag') { if (!routing.failoverEnabled) print(tag); exit(0); }
let delay = json(readfile(ARGV[2]) || '{}').delay;
let explicit = ARGV[3] == 'diagnose', active = !routing.failoverEnabled && (explicit || ARGV[3] == 'active');
let startedFor = ARGV[5], probeAt = int(ARGV[4] || 0);
function validDelay(value) { return type(value) == 'int' && value > 0 && value < 60000; }
// Clash serializes URLTestHistory.Time as RFC3339, including fractional seconds
// and local UTC offsets. Interpret the sample independently of the router's TZ.
function historyTime(value) {
    let parts = match(value || '', /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/);
    if (!parts) return null;
    let stamp = timegm({ year: int(parts[1]), mon: int(parts[2]), mday: int(parts[3]),
        hour: int(parts[4]), min: int(parts[5]), sec: int(parts[6]) });
    if (parts[8] != 'Z') {
        let offset = int(substr(parts[8], 1, 2)) * 3600 + int(substr(parts[8], 4, 2)) * 60;
        stamp -= substr(parts[8], 0, 1) == '+' ? offset : -offset;
    }
    return stamp > 0 ? stamp : null;
}
let receivedAt = time();
let oldSamples = json(readfile('/var/run/obhod/telemetry.json') || '{}').samples || {};
let samples = {}, selected, historyUnavailable = false, probeOk = false;
for (let tunnel in settings.profile.tunnels) {
    let key = 'tunnel-' + replace(tunnel.id, /[^a-z0-9_-]/gi, '_');
    let proxy = proxies[key], history = proxy?.history || [];
    let latest = length(history) ? history[length(history) - 1] : null;
    let stamp = historyTime(latest?.time);
    let sample = oldSamples[key] || {};
    if (stamp != null && stamp > (sample.checkedAt || 0) && stamp > (sample.failedAt || 0)) {
        if (validDelay(latest.delay)) sample = { delay: latest.delay, checkedAt: stamp };
        else sample.failedAt = stamp;
    }
    if (key == tag) {
        selected = tunnel;
        if (active && key == startedFor && probeAt > 0) {
            probeOk = validDelay(delay);
            if (probeOk) sample = { delay, checkedAt: probeAt };
            else sample.failedAt = probeAt;
        }
        // A failed probe or connection can remove urltest history. The API
        // doesn't expose why it was removed or when, so report only its absence.
        historyUnavailable = !active && !!proxy && !latest && !!sample.checkedAt;
    }
    if (sample.checkedAt || sample.failedAt) samples[key] = sample;
}
let sample = samples[tag] || {};
let interval = match(routing.failoverInterval || '15s', /^([0-9]+)(s|m|h)$/);
let maxAge = !routing.failoverEnabled || active ? 90 : interval ? int(interval[1]) * (interval[2] == 'h' ? 3600 : interval[2] == 'm' ? 60 : 1) : 15;
let route = { name: selected?.name || '', tag, delay: sample.delay,
    checkedAt: sample.checkedAt, receivedAt, diagnosedAt: explicit && startedFor == tag && probeAt > 0 ? probeAt : null,
    failedAt: sample.failedAt, historyUnavailable, maxAge, probeOk, passiveGroup: explicit && routing.failoverEnabled };
printf('%J\n', { route, samples });
