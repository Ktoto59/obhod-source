const fs = require('node:fs');
const path = require('node:path');
const { DEFAULT_CONFIG, parseWireGuardConfig, validateConfig } = require('../../../shared/profile');
const { strictProfile } = require('./native-profile');

function atomicWrite(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.tmp`;
  const fd = fs.openSync(temporary, 'w', 0o600);
  try { fs.writeFileSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(temporary, file);
}

class ProfileStore {
  constructor(userDataPath, safeStorage) {
    this.filePath = path.join(userDataPath, 'profile.json');
    this.safeStorage = safeStorage;
  }

  decrypt(value) {
    if (!value || !this.safeStorage.isEncryptionAvailable()) return '';
    return this.safeStorage.decryptString(Buffer.from(value, 'base64'));
  }

  protect(value) {
    if (!this.safeStorage.isEncryptionAvailable()) throw new Error('Защищённое хранилище Windows недоступно.');
    return this.safeStorage.encryptString(JSON.stringify(value)).toString('base64');
  }

  load() {
    return this.read().profile;
  }

  read(strict = false) {
    let raw;
    try {
      raw = fs.readFileSync(this.filePath, 'utf8');
      return this.decode(JSON.parse(raw), strict);
    } catch (error) {
      if (strict && (raw !== undefined || error.code !== 'ENOENT')) throw new Error('Не удалось открыть сохранённый профиль Windows. Данные оставлены без изменений.');
      return { profile: validateConfig(structuredClone(DEFAULT_CONFIG)), subscription: null };
    }
  }

  decode(stored, strict = false) {
    if (stored.version >= 2 || stored.native || Object.hasOwn(stored, 'tunnelsProtected')) {
      if (strict && (!(stored.version >= 2) || !stored.tunnelsProtected ||
          (stored.native && !stored.routingProtected))) throw new Error('Неполный защищённый профиль.');
      const tunnels = JSON.parse(this.decrypt(stored.tunnelsProtected));
      const routing = stored.routingProtected ? JSON.parse(this.decrypt(stored.routingProtected)) : stored.routing;
      const normalize = strict && stored.native ? strictProfile : validateConfig;
      const profile = normalize({ version: stored.version, tunnels, routing });
      let subscription = null;
      if (Object.hasOwn(stored, 'subscriptionProtected')) {
        try { subscription = JSON.parse(this.decrypt(stored.subscriptionProtected)); } catch (error) { if (strict) throw error; }
      }
      return { profile, subscription, ...(stored.native ? { native: stored.native } : {}) };
    }
    return { profile: this.migrateLegacy(stored), subscription: null };
  }

  migrateLegacy(stored) {
    const config = structuredClone(DEFAULT_CONFIG);
    if (stored.protocol === 'wireguard' && stored.tunnelConfigProtected) {
      const tunnel = parseWireGuardConfig(this.decrypt(stored.tunnelConfigProtected), stored.name || 'Импортированный WireGuard');
      config.tunnels = [tunnel];
      config.routing.activeTunnelId = tunnel.id;
    }
    if (Array.isArray(stored.ruleSets)) config.routing.presetIds = stored.ruleSets;
    if (Array.isArray(stored.domains) || Array.isArray(stored.cidrs)) {
      config.routing.localLists = [{
        id: 'legacy-local', name: 'Мои списки', enabled: true,
        domains: stored.domains || [], cidrs: stored.cidrs || []
      }];
    }
    config.routing.listenPort = stored.listenPort || 2080;
    config.routing.trafficMode = stored.enableSystemProxy === false ? 'local-proxy' : 'system-proxy';
    config.routing.enableSystemProxy = config.routing.trafficMode === 'system-proxy';
    return validateConfig(config);
  }

  encode(input, subscription = null, native = null) {
    const config = validateConfig(input);
    if (!this.safeStorage.isEncryptionAvailable()) throw new Error('Защищённое хранилище Windows недоступно.');
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const stored = {
      version: 6,
      ...(native ? { native, routingProtected: this.protect(config.routing) } : { routing: config.routing }),
      tunnelsProtected: this.protect(config.tunnels)
    };
    if (subscription) stored.subscriptionProtected = this.protect(subscription);
    return stored;
  }

  commit(stored) {
    // Offline edits can start a new session. Retire only the journal whose
    // reference was replaced, after the atomic profile write succeeded.
    const dir = path.dirname(this.filePath);
    let prior;
    if (!stored.native?.session && !fs.existsSync(path.join(dir,'native-transaction.json'))) {
      try { prior = JSON.parse(fs.readFileSync(this.filePath,'utf8')).native?.session; }
      catch { /* Absent or unknown ownership. Leave all journals untouched. */ }
    }
    atomicWrite(this.filePath, JSON.stringify(stored, null, 2));
    if (typeof prior === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(prior)) {
      try { fs.unlinkSync(path.join(dir,'native-' + prior + '.state')); }
      catch { /* A locked or missing journal cannot invalidate the committed profile. */ }
    }
  }

  save(input, subscription = null, native = null) {
    const config = validateConfig(input);
    this.commit(this.encode(config, subscription, native));
    return config;
  }
}

module.exports = { ProfileStore, atomicWrite };
