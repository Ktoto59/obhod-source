// SPDX-License-Identifier: Apache-2.0
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { validateConfig, validateConnection } = require('../../../shared/profile');
const { RuleSetService } = require('./rule-set-service');
const { NativeClient, NativeProxy, requireSuccess, problem } = require('./native-client');
const { atomicWrite } = require('./profile-store');
const { strictProfile } = require('./native-profile');

function sameRevision(a, b) {
  return (a?.active || '') === (b?.active || '') && (a?.pending || '') === (b?.pending || '');
}
function changed() { return new Error('Настройки уже изменились. Откройте свежий профиль и повторите действие.'); }
function recoveryError() { return new Error('Не удалось проверить данные восстановления Native. Профиль и журнал оставлены без изменений.'); }

class NativeService {
  constructor(options) {
    this.store = options.store;
    this.client = options.client || new NativeClient(options);
    this.proxy = options.proxy || new NativeProxy(this.client, options.userDataPath);
    this.onEvent = options.onEvent;
    this.userDataPath = options.userDataPath;
    this.rules = options.rules || new RuleSetService(path.join(this.userDataPath, 'native'), (t, m) => this.emit(t, m));
    this.intent = path.join(this.userDataPath, 'native-transaction.json');
    this.queue = Promise.resolve();
    this.busy = 0;
    this.process = null;
    this.last = null;
    this.canRollback = false;
    this.lastError = null;
    this.epoch = 0;
  }

  emit(type, message, details = {}) {
    this.onEvent({ type, message, timestamp: new Date().toISOString(), ...details });
  }
  isRunning() { return Boolean(this.process && this.process.exitCode === null && !this.process.signalCode); }
  status() {
    return { backend: 'native', running: this.isRunning(), error: this.lastError, startedAt: this.isRunning() ? this.last?.started : null,
      native: this.last, canRollback: this.canRollback, ruleStatus: this.ruleStatus, engineVersion: this.engineVersion || '' };
  }
  async versionInfo() { this.engineVersion = await this.client.version(); return this.engineVersion; }

  serialize(task) {
    this.busy++;
    const p = this.queue.then(task).catch(error => {
      this.lastError = error.message;
      this.emit('error', error.message);
      throw error;
    }).finally(() => { this.busy--; });
    this.queue = p.catch(() => {});
    return p;
  }

  async inspect() {
    if (!this.isRunning() || this.stopping || !this.ready) return this.status();
    const child = this.process;
    let reply;
    try { reply = await this.client.call('status', null, ['-events']); } catch (error) {
      if (child !== this.process || this.stopping || !this.ready) return this.status();
      throw error;
    }
    if (child !== this.process || this.stopping || !this.ready) return this.status();
    if (reply.pid !== child.pid) throw changed();
    for (const event of reply.events || []) {
      if (event.sequence <= this.logSequence) continue;
      this.logSequence = event.sequence;
      this.emit('log', '[' + event.level + '] ' + event.message, { timestamp: event.time });
    }
    delete reply.events;
    if (!this.last || this.last.pid !== reply.pid || reply.generation > this.last.generation ||
        reply.generation === this.last.generation && (reply.operation || 0) >= (this.last.operation || 0)) this.last = reply;
    return this.status();
  }

  // Stage only encrypted user data. The atomic core journal is the commit
  // marker. A lost launch/apply receipt is resolved by exact revision IDs.
  async recover() {
    if (!fs.existsSync(this.intent)) return;
    let before, stored;
    try {
      ({ before, stored } = JSON.parse(fs.readFileSync(this.intent, 'utf8')));
      const meta = stored.native;
      if (!before || typeof meta.session !== 'string' || !meta.session ||
          typeof meta.active !== 'string' || !meta.active ||
          Boolean(meta.pending) !== Boolean(meta.confirmed)) throw changed();
    } catch { throw recoveryError(); }
    const child = this.isRunning() && this.ready && this.process;
    const durable = child ? await this.client.call('status', null, ['-settled']) : await this.client.state(stored.native.session);
    if (child && durable.pid !== child.pid) throw changed();
    if (sameRevision(durable, stored.native)) {
      // A matching marker identifies the revision but does not establish
      // that the staged DPAPI blobs (including rollback) are still readable.
      try {
        this.store.decode(stored, true);
        for (const key of ['previous', 'confirmed']) {
          if (Object.hasOwn(stored.native, key)) strictProfile(this.unpack(stored.native[key]).profile);
        }
      } catch { throw recoveryError(); }
      this.store.commit(stored);
      this.canRollback = Boolean(stored.native.confirmed || stored.native.previous);
    }
    else if (!sameRevision(durable, before)) throw new Error('Состояние Native расходится с журналом. Автоматическое применение остановлено.');
    fs.unlinkSync(this.intent);
  }

  async transaction(before, record, metadata, operation) {
    const stored = this.store.encode(record.profile, record.subscription, metadata);
    atomicWrite(this.intent, JSON.stringify({ before: { active: before?.active, pending: before?.pending }, stored }));
    let reply;
    try {
      reply = await operation();
      if (!sameRevision(reply, metadata)) throw changed();
    } catch (error) {
      if (error.code === 'unavailable' && this.isRunning()) {
        try {
          const status = await this.client.call('status', null, ['-settled']);
          if (status.pid === this.process.pid && sameRevision(status, metadata)) reply = status;
        } catch { /* reconcile from the durable marker below */ }
      }
      if (!sameRevision(reply, metadata)) {
        await this.recover();
        throw error;
      }
    }
    this.store.commit(stored);
    this.canRollback = Boolean(metadata.confirmed || metadata.previous);
    fs.unlinkSync(this.intent);
    return reply;
  }

  async document(input, revision, base) {
    const profile = strictProfile(input);
    const doc = { schema: 1, revision, base, profile };
    if (profile.routing.trafficMode === 'tun') doc.fakePath = path.join(this.userDataPath, 'native-fake.db');
    const prepared = await this.rules.prepare(profile, { native: true,
      verify: files => this.client.call('validate', { ...doc, preparedRuleSets: files })
    });
    doc.preparedRuleSets = prepared.preparedRuleSets;
    return { doc, ruleStatus: prepared.ruleStatus };
  }

  checkProfile(input) { return this.serialize(() => this.validateProfile(input)); }

  async validateProfile(input) {
    const { doc } = await this.document(input, randomUUID());
    return this.client.call('validate', doc);
  }

  pack(record) { return this.store.protect({ profile: record.profile, subscription: record.subscription }); }
  unpack(data) { return JSON.parse(this.store.decrypt(data)); }
  activeRecord(saved) { return saved.native?.confirmed ? this.unpack(saved.native.confirmed) : saved; }

  async current(saved) {
    await this.inspect();
    if (!this.isRunning() || !this.ready || !sameRevision(saved.native, this.last)) throw changed();
    return this.last;
  }

  apply(input, options = {}) {
    return this.serialize(async () => {
      await this.recover();
      const saved = this.store.read(true);
      if (options.guard && !options.guard()) throw changed();
      if (options.expectedActive !== undefined &&
          (!this.isRunning() || !this.ready || saved.native?.active !== options.expectedActive || saved.native?.pending)) throw changed();
      if (options.edit !== undefined && options.edit !== (saved.native?.edit || '')) throw changed();
      const profile = strictProfile(input);
      const record = { profile, subscription: options.subscription === undefined ? saved.subscription : options.subscription };
      const identical = equal(profile, saved.profile) && equal(record.subscription, saved.subscription);
      if (!this.isRunning()) {
        if (identical) return this.status();
        if (profile.tunnels.length) await this.validateProfile(profile);
        if (options.guard && !options.guard()) throw changed();
        this.store.save(profile, record.subscription, { edit: randomUUID() });
        this.last = null;
        this.epoch++;
        return this.status();
      }
      const active = await this.current(saved);
      const revision = randomUUID();
      const { doc, ruleStatus } = await this.document(profile, revision, active.pending || active.active);
      const plan = await this.client.call('plan', doc);
      if (options.guard && !options.guard()) throw changed();
      if (plan.result === 'noop') {
        if (active.pending && !plan.plan?.restart?.length) throw new Error('Есть ожидающая ревизия. Сначала отмените её или перезапустите сервис.');
        this.last = await this.client.call('apply', doc);
        if (!identical) this.store.save(profile, record.subscription, { ...saved.native, edit: randomUUID() });
      } else {
        const pending = Boolean(plan.plan?.restart?.length);
        const retained = this.pack(this.activeRecord(saved));
        const metadata = { edit: identical ? saved.native.edit : randomUUID(), session: saved.native.session,
          active: pending ? active.active : revision, pending: pending ? revision : undefined,
          previous: pending ? saved.native.previous : retained, confirmed: pending ? retained : undefined };
        this.last = await this.transaction(active, record, metadata, () => this.client.call('apply', doc));
      }
      if (!this.last.pending) { this.runningProfile = profile; this.ruleStatus = ruleStatus; }
      this.syncRefreshTimer();
      this.lastError = null;
      if (!identical || this.last.result !== 'noop') this.epoch++;
      this.emit('status', this.last.pending ? 'Ожидается явный перезапуск Native.' : 'Native подтвердил настройки.');
      return this.status();
    });
  }

  rollback() {
    return this.serialize(async () => {
      await this.recover();
      if (!this.isRunning()) throw new Error('Для отката включите Native.');
      const saved = this.store.read(true);
      const current = await this.current(saved);
      const m = saved.native;
      if (!m.confirmed && !m.previous) throw new Error('Нет предыдущей подтверждённой ревизии.');
      const record = this.unpack(m.confirmed || m.previous);
      // Replaying the previous subscription's overdue clock would immediately
      // undo the user's explicit rollback.
      if (record.subscription?.interval && record.subscription.nextAt <= Date.now()) {
        record.subscription.nextAt = Date.now() + record.subscription.interval * 3600000;
      }
      const revision = current.pending || randomUUID();
      const args = ['-base', current.active, '-revision', revision];
      const restart = !current.pending && (await this.client.call('plan-rollback', null, args)).plan?.restart?.length;
      const metadata = { edit: randomUUID(), session: m.session,
        active: current.pending || restart ? current.active : revision, previous: current.pending || restart ? m.previous : this.pack(saved),
        ...(restart ? { pending: revision, confirmed: this.pack(saved) } : {}) };
      this.last = await this.transaction(current, record, metadata, () => this.client.call(current.pending ? 'discard' : 'rollback', null,args));
      if (!restart) this.runningProfile = record.profile;
      this.syncRefreshTimer();
      this.lastError = null;
      this.epoch++;
      this.emit('status', current.pending ? 'Ожидающие изменения отменены.' : restart ? 'Для возврата ревизии перезапустите Native.' : 'Возвращена предыдущая ревизия.');
      return this.status();
    });
  }

  start(input, automatic = false) {
    return this.serialize(async () => {
      if (this.isRunning()) return this.inspect();
      await this.recover();
      await this.versionInfo();
      const saved = this.store.read(true);
      const m = saved.native;
      const record = automatic && m?.pending ? this.activeRecord(saved) : saved;
      const profile = record.profile;
      if (!automatic && input && !equal(strictProfile(input), profile)) throw changed();
      const keepProxy = automatic && this.proxy.hasBackup();
      if (keepProxy) {
        if (profile.routing.trafficMode !== 'system-proxy') throw changed();
        await this.proxy.check(profile.routing.listenPort);
      } else if (this.proxy.hasBackup()) await this.proxy.restore();
      const confirm = Boolean(!automatic && m?.pending);
      const session = m?.session || randomUUID();
      const revision = (confirm ? m.pending : m?.active) || randomUUID();
      let doc;
      if (m?.session) {
        if (!sameRevision(await this.client.state(session), m)) throw changed();
      } else {
        const prepared = await this.document(profile, revision);
        doc = prepared.doc;
        this.ruleStatus = prepared.ruleStatus;
      }
      const launch = async () => {
        const { child, receipt } = this.client.launch(doc, session, confirm);
        this.process = child;
        this.logSequence = 0;
        child.once('close', () => {
          if (this.process !== child) return;
          this.process = null;
          this.syncRefreshTimer();
          if (this.stopping || !this.ready) return;
          this.ready = false;
          this.lastError = 'Процесс Native завершился. Ожидается восстановление.';
          // Keep the owned proxy in place until recovery or explicit stop.
          this.emit('error', this.lastError, { unexpectedExit: true });
        });
        const reply = requireSuccess(await receipt);
        if (reply.pid !== child.pid || reply.active !== revision || !reply.managed) throw changed();
        return reply;
      };
      try {
        if (!m?.session || confirm) {
          const metadata = { edit: m?.edit || '', session, active: revision, previous: confirm ? m.confirmed : undefined };
          this.last = await this.transaction(m, record, metadata, launch);
        } else {
          this.last = await launch();
          this.canRollback = Boolean(m.confirmed || m.previous);
        }
        this.runningProfile = profile;
        if (profile.routing.trafficMode === 'system-proxy') await this.proxy.enable(profile.routing.listenPort);
        if (!this.isRunning()) throw problem();
        this.ready = true;
        this.lastError = null;
        this.epoch++;
        this.syncRefreshTimer();
        this.emit('status', 'Экспериментальное ядро Native запущено.');
        return this.status();
      } catch (error) {
        await this.shutdown(keepProxy);
        throw error;
      }
    });
  }

  syncRefreshTimer() {
    const routing = this.runningProfile?.routing;
    const enabled = this.ready && this.isRunning() && !this.last?.pending && routing &&
      (routing.presetIds.length || routing.remoteLists.some(list => list.enabled));
    if (!enabled) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    } else if (!this.refreshTimer) {
      this.refreshTimer = setInterval(() => this.refreshLists().catch(() => {}), 60000);
      this.refreshTimer.unref();
    }
  }

  async refreshLists() {
    if (!this.isRunning() || this.busy || this.last?.pending) return;
    const { profile, native } = this.store.read(true);
    if (!profile.routing.presetIds.length && !profile.routing.remoteLists.some(l => l.enabled)) return;
    if (this.rules.nativeDue && !this.rules.nativeDue(profile)) return;
    const epoch = this.epoch;
    return this.apply(profile, { edit: native.edit, guard: () => this.epoch === epoch && this.isRunning() });
  }

  resume() {
    return this.serialize(async () => {
      const status = await this.inspect();
      if (!status.running) throw problem();
      const routing = this.runningProfile?.routing;
      if (routing?.trafficMode === 'system-proxy') await this.proxy.check(routing.listenPort);
      await this.client.call('reconcile');
      return this.inspect();
    });
  }

  async shutdown(keepProxy = false) {
    this.stopping = true;
    this.ready = false;
    this.syncRefreshTimer();
    try {
      const child = this.process;
      if (child) {
        const exited = new Promise(resolve => child.once('close', resolve));
        try { await this.client.call('stop'); } catch { /* wait for confirmed exit */ }
        const kill = setTimeout(() => child.kill(), 4000);
        try { await exited; } finally { clearTimeout(kill); }
      }
      this.runningProfile = null;
      if (!keepProxy) await this.proxy.restore();
      this.epoch++;
      return this.status();
    } finally { this.stopping = false; }
  }

  stop() { return this.serialize(() => this.shutdown()); }

  async testTunnel(input, testUrl) {
    const t = validateConnection(input);
    const profile = validateConfig({ tunnels: [t], routing: { testUrl, activeTunnelId: t.id,
      trafficMode: 'local-proxy', presetIds: [], localLists: [], remoteLists: [] } });
    const result = await this.client.call('probe', { schema: 1, revision: randomUUID(), profile });
    return { ok: true, latency: result.durationUs / 1000, message: 'Проверка через Native пройдена.' };
  }

  async connectionInfo() {
    const p = this.runningProfile;
    if (!p) throw new Error('Сервис не запущен.');
    const { native } = await this.inspect();
    const g = native?.groups?.['obhod-auto'] || native?.groups?.['obhod-manual'];
    const id = g?.selected || p.routing.activeTunnelId;
    const t = p.tunnels.find(item => item.id === id);
    if (!t) throw changed();
    const latency = g?.delayMs?.[id];
    return { tunnelId: id, name: t.name, host: t.server || t.endpointHost, type: t.type, automatic: p.routing.failoverEnabled,
      available: g ? latency > 0 : null, waiting: !latency, latency: latency > 0 ? latency : null };
  }
}

module.exports = { NativeService, strictProfile };
