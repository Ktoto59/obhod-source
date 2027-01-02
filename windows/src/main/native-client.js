// SPDX-License-Identifier: Apache-2.0
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');

const errors = {
  unavailable: 'Ядро не подтвердило команду', unsupported: 'Эта сборка не поддерживает настройку',
  conflict: 'Активная ревизия изменилась. Обновите профиль', listen_failed: 'Локальный порт уже занят',
  invalid_config: 'Проверьте настройку', resource_limit: 'Недостаточно ресурсов для применения',
  recovery_failed: 'Не удалось восстановить состояние', tun_failed: 'Проверьте права и доступность TUN',
  commit_failed: 'Не удалось сохранить ревизию', probe_failed: 'Проверка соединения не пройдена'
};
function problem(reply) {
  const { code, path: field, reason } = reply?.error || { code: 'unavailable' };
  const error = new Error([errors[code] || 'Native отклонил операцию', field, reason].filter(Boolean).join(' · '));
  error.code = code; error.reply = reply;
  return error;
}
function requireSuccess(reply) {
  if (!reply || reply.ipc !== 1 || reply.result === 'error') throw problem(reply);
  return reply;
}

// A single line is the launch/command receipt. Never echo argv, stdin or
// stderr. Long-lived children close their input after the configuration.
function launch(binary, args, input, timeout = 30000) {
  const child = spawn(binary, args, { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
  const receipt = new Promise((resolve, reject) => {
    let data = '', done = false;
    const finish = (reply) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (reply?.ipc === 1) resolve(reply);
      else reject(problem());
    };
    const timer = setTimeout(() => { child.kill(); finish(); }, timeout);
    child.stdin.on('error', () => {});
    child.once('error', () => finish());
    child.once('close', () => finish());
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (done) return;
      data += chunk;
      if (data.length > 1024 * 1024) { child.kill(); finish(); return; }
      if (data.includes('\n')) {
        try { finish(JSON.parse(data.slice(0, data.indexOf('\n')))); } catch { finish(); }
      }
    });
    child.stdin.end(input ? JSON.stringify(input) : '');
  });
  return { child, receipt };
}

class NativeClient {
  constructor({ userDataPath, resourcesPath, appPath, binary, proxyBinary }) {
    const bundled = name => [path.join(resourcesPath, 'runtime', name), path.join(appPath, 'windows', 'runtime', name)];
    this.flavor = 'full';
    this.paths = {
      full: binary ? [binary] : bundled('obhod-core.exe'),
      proxy: binary ? [proxyBinary].filter(Boolean) : bundled('obhod-core-proxy.exe')
    };
    this.data = userDataPath;
    this.ipc = process.platform === 'win32' ? 'obhod-' + randomUUID() : path.join(this.data, 'native.sock');
  }

  available(flavor) {
    return ['full', 'proxy'].includes(flavor) && this.paths[flavor].some(p => fs.existsSync(p));
  }

  binary(flavor = this.flavor) {
    if (!['full', 'proxy'].includes(flavor)) throw new Error('Неизвестная сборка Native.');
    const file = this.paths[flavor].find(p => fs.existsSync(p));
    if (!file) throw new Error('Выбранная сборка Obhod Native отсутствует. Выберите другую сборку или штатное ядро.');
    return file;
  }

  async capabilities(flavor = this.flavor) {
    const r = await launch(this.binary(flavor), ['capabilities']).receipt;
    if (r.name !== 'obhod-core' || r.schema !== 1 || r.ipc !== 1 || !Array.isArray(r.outbounds) ||
        typeof r.version !== 'string' || !r.version || (process.platform === 'win32' && (r.os !== 'windows' || r.arch !== 'amd64'))) {
      throw new Error('Несовместимая сборка Native.');
    }
    if (!['http', 'socks5', 'vless', 'shadowsocks', 'trojan', 'anytls', 'tuic', 'hysteria2'].every(p => r.outbounds.includes(p)) ||
        !r.utls || !r.reality || !r.quic ||
        flavor === 'full' && (!r.outbounds.includes('wireguard') || !r.outbounds.includes('awg')) ||
        flavor === 'proxy' && (r.outbounds.includes('wireguard') || r.outbounds.includes('awg'))) {
      throw new Error('Состав протоколов Native не соответствует выбранной сборке.');
    }
    return r;
  }

  async version() {
    return 'Obhod Native ' + (await this.capabilities()).version;
  }

  statePath(session) {
    if (!/^[0-9a-f-]{36}$/.test(session)) throw new Error('Повреждена ссылка на журнал Native.');
    return path.join(this.data, 'native-' + session + '.state');
  }

  launch(doc, session, confirm) {
    const args = ['run', '-managed', '-ipc', this.ipc, '-state', this.statePath(session)];
    if (confirm) args.push('-confirm-pending');
    if (process.platform === 'win32') args.push('-parent', String(process.pid));
    return launch(this.binary(), args, doc, 45000);
  }

  async call(cmd, doc, extra = []) {
    const args = [cmd, ...extra];
    if (['apply', 'rollback', 'discard'].includes(cmd)) args.push('-managed');
    if (!['validate', 'state', 'probe', 'system-proxy'].includes(cmd)) args.push('-ipc', this.ipc);
    const r = await launch(this.binary(), args, doc, cmd === 'status' && !args.includes('-settled') ? 4500 : 30000).receipt;
    if (cmd === 'status' && r.pid) return r; // last apply may have failed
    return requireSuccess(r);
  }

  state(session) { return this.call('state', null, ['-state', this.statePath(session)]); }
}

class NativeProxy {
  constructor(client, dir) {
    this.client = client;
    this.file = path.join(dir, 'native-proxy.state');
  }
  hasBackup() { return fs.existsSync(this.file); }
  call(action, port) {
    const args = ['-action', action, '-state', this.file];
    if (port !== undefined) args.push('-port', String(port));
    return this.client.call('system-proxy', null, args);
  }
  enable(port) { return this.call('enable', port); }
  check(port) { return this.call('check', port); }
  restore() { if (this.hasBackup()) return this.call('restore'); }
}

module.exports = { NativeClient, NativeProxy, problem, requireSuccess };
