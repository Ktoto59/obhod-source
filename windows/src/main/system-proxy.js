const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { atomicWrite } = require('./profile-store');

const execFileAsync = promisify(execFile);
const INTERNET_SETTINGS = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';

async function regQuery(name) {
  try {
    const { stdout } = await execFileAsync('reg.exe', ['query', INTERNET_SETTINGS, '/v', name], { windowsHide: true });
    const match = stdout.match(new RegExp(`${name}\\s+REG_\\w+\\s+(.+)$`, 'mi'));
    return match?.[1]?.trim() ?? null;
  } catch {
    return null;
  }
}

async function regAdd(name, type, value) {
  await execFileAsync('reg.exe', ['add', INTERNET_SETTINGS, '/v', name, '/t', type, '/d', String(value), '/f'], { windowsHide: true });
}

async function regDelete(name) {
  try {
    await execFileAsync('reg.exe', ['delete', INTERNET_SETTINGS, '/v', name, '/f'], { windowsHide: true });
  } catch {}
}

class SystemProxy {
  constructor(userDataPath, platform = process.platform, registry = {}) {
    this.statePath = path.join(userDataPath, 'proxy-backup.json');
    this.platform = platform;
    this.restorePromise = null;
    this.query = registry.query || regQuery;
    this.add = registry.add || regAdd;
    this.remove = registry.remove || regDelete;
  }

  async enable(port) {
    if (this.platform !== 'win32') return;
    if (this.hasBackup()) await this.restore();
    const backup = { owned: { ProxyServer: `127.0.0.1:${port}`, ProxyOverride: '<local>;localhost;127.*', ProxyEnable: '0x1' } };
    for (const name of Object.keys(backup.owned)) backup[name] = await this.query(name);
    atomicWrite(this.statePath, JSON.stringify(backup));
    try {
      for (const [name, value] of Object.entries(backup.owned)) {
        if (await this.query(name) !== backup[name]) throw new Error('Настройки прокси были изменены другой программой.');
        await this.add(name, name === 'ProxyEnable' ? 'REG_DWORD' : 'REG_SZ', value);
      }
    } catch (error) {
      await this.restore();
      throw error;
    }
  }

  async restore() {
    if (this.platform !== 'win32') return;
    if (this.restorePromise) return this.restorePromise;
    this.restorePromise = this.restoreOnce();
    try {
      await this.restorePromise;
    } finally {
      this.restorePromise = null;
    }
  }

  async restoreOnce() {
    if (!fs.existsSync(this.statePath)) return;
    const backup = JSON.parse(fs.readFileSync(this.statePath, 'utf8'));
    const order = backup.owned ? ['ProxyEnable', 'ProxyOverride', 'ProxyServer'] : ['ProxyEnable', 'ProxyServer', 'ProxyOverride'];
    for (const name of order) {
      // An externally replaced server also owns its enable flag and bypass rules.
      if (backup.owned && await this.query('ProxyServer') !== backup.owned.ProxyServer) break;
      if (backup.owned && await this.query(name) !== backup.owned[name]) continue;
      await this.restoreValue(name, name === 'ProxyEnable' ? 'REG_DWORD' : 'REG_SZ', backup[name]);
    }
    try {
      fs.unlinkSync(this.statePath);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }

  async restoreValue(name, type, value) {
    if (value === null || value === undefined) await this.remove(name);
    else await this.add(name, type, value);
  }

  hasBackup() { return fs.existsSync(this.statePath); }
}

module.exports = { SystemProxy };
