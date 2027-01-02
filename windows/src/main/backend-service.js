// SPDX-License-Identifier: Apache-2.0
const fs = require('node:fs');
const path = require('node:path');
const { SingBoxService } = require('./sing-box-service');
const { NativeService } = require('./native-service');
const { atomicWrite } = require('./profile-store');

class BackendService {
  constructor(options) {
    this.onEvent = options.onEvent;
    this.store = options.store;
    this.file = path.join(options.userDataPath, 'backend.json');
    const shared = { ...options, onEvent: event => this.onEvent(event) };
    this.legacy = new SingBoxService(shared);
    this.native = new NativeService(shared);
    this.backend = 'unknown';
    try {
      if (fs.lstatSync(this.file, { throwIfNoEntry: false })) {
        const choice = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        if (choice.backend === 'native') {
          const flavor = choice.flavor === undefined ? 'full' : choice.flavor;
          if (!['full', 'proxy'].includes(flavor)) throw new Error('Неизвестная сборка Native.');
          this.native.client.flavor = flavor;
        }
        if (['sing-box', 'native'].includes(choice.backend)) this.backend = choice.backend;
      } else if (fs.lstatSync(this.store.filePath, { throwIfNoEntry: false })) {
        // Profiles from before the selector used sing-box. Leave them untouched.
        this.backend = 'sing-box';
      } else {
        // Record the default before the first save so the next launch can
        // distinguish this profile from one created before the selector.
        atomicWrite(this.file, JSON.stringify({ backend: 'native', flavor: 'full' }));
        this.backend = 'native';
      }
    } catch { this.backend = 'unknown'; }
    this.inProgress = 0;
  }

  get isNative() { return this.backend === 'native'; }
  confirmedProfile() {
    return this.isNative ? this.native.activeRecord(this.store.read(true)).profile : this.store.load();
  }
  get current() {
    if (this.backend === 'unknown') throw new Error('Повреждён выбор ядра. Выберите его заново в настройках.');
    return this.isNative ? this.native : this.legacy;
  }
  get process() { return this.isNative ? this.native.process : this.legacy.process; }
  get busy() { return Boolean(this.inProgress || this.native.busy || this.switching); }
  get revision() { return this.backend + '-' + this.native.epoch; }
  isRunning() { return this.native.isRunning() || this.legacy.isRunning(); }
  selection() {
    const client = this.native.client;
    return { backend: this.backend, nativeFlavor: client.flavor || 'full',
      nativeFull: client.available('full'), nativeProxy: client.available('proxy') };
  }
  status() {
    if (this.backend === 'unknown') return { running: false, ...this.selection(), error: 'Выберите ядро в настройках.' };
    return { ...this.current.status(), ...this.selection() };
  }
  async inspect() {
    if (!this.isNative) return this.status();
    return { ...await this.native.inspect(), ...this.selection() };
  }
  async recoverStaleProxy(autostart = false) {
    if (this.isRunning()) throw new Error('Нельзя восстанавливать прокси при работающем ядре.');
    if (this.isNative) await this.native.recover();
    if (this.native.proxy.hasBackup()) {
      const saved = autostart && this.isNative && this.store.read(true);
      const active = saved && this.native.activeRecord(saved);
      if (active && active.profile.routing.startOnLaunch && active.profile.routing.trafficMode === 'system-proxy') {
        await this.native.proxy.check(active.profile.routing.listenPort);
      } else await this.native.proxy.restore();
    }
    if (this.legacy.proxy.hasBackup()) await this.legacy.recoverStaleProxy();
  }
  async choose(backend, flavor = 'full') {
    if (!['sing-box', 'native'].includes(backend)) throw new Error('Неизвестное ядро.');
    if (!['full', 'proxy'].includes(flavor)) throw new Error('Неизвестная сборка Native.');
    if (this.isRunning() || this.busy) throw new Error('Перед сменой ядра отключите сервис.');
    this.switching = true;
    try {
      if (!this.isNative) await this.native.recover();
      await this.recoverStaleProxy();
      let caps;
      if (backend === 'native') {
        caps = await this.native.client.capabilities(flavor);
        const saved = this.store.read(true);
        const profiles = [saved.profile];
        if (saved.native?.confirmed) profiles.push(this.native.activeRecord(saved).profile);
        for (const { routing, tunnels } of profiles) {
          const selected = routing.failoverEnabled ? routing.failoverTunnelIds : [routing.activeTunnelId];
          if (tunnels.some(t => selected.includes(t.id) && !caps.outbounds.includes(t.type))) {
            throw new Error('Выбранное подключение не поддерживается этой сборкой. Для WireGuard и AmneziaWG выберите полную сборку.');
          }
        }
      } else await this.legacy.selectCore(null);
      atomicWrite(this.file, JSON.stringify(backend === 'native' ? { backend, flavor } : { backend }));
      if (caps) {
        this.native.client.flavor = flavor;
        this.native.engineVersion = 'Obhod Native ' + caps.version;
        this.native.lastError = null;
      }
      this.backend = backend;
      this.native.epoch++;
      return this.status();
    } finally { this.switching = false; }
  }
  async use(name, ...args) {
    if (this.switching) throw new Error('Дождитесь завершения смены ядра.');
    this.inProgress++;
    try { return await this.current[name](...args); } finally { this.inProgress--; }
  }
  start(profile, automatic) { return this.use('start', profile, automatic); }
  stop() { return this.use('stop'); }
  apply(profile, options) { return this.use('apply', profile, options); }
  rollback() { return this.use('rollback'); }
  restart(profile) { return this.isNative ? this.use('resume') : this.use('restart', profile); }
  async versionInfo() { return this.current.versionInfo(); }
  connectionInfo(profile) { return this.use('connectionInfo', profile); }
  testTunnel(tunnel) { return this.use('testTunnel', tunnel); }
  checkProfile(profile) { return this.use('checkProfile', profile); }
  selectCore(file, profile) {
    if (this.backend !== 'sing-box') throw new Error('Для выбора sing-box.exe сначала выберите sing-box.');
    return this.use('selectCore', file, profile);
  }
}

module.exports = { BackendService };
