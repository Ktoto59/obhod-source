// SPDX-License-Identifier: Apache-2.0
// Electron DOM + real LuCI loader, client code and OpenWrt rpcd scripts.
// Node hosts no network listener. Only send disposable test data to the isolated fixture.
'use strict';
const { app, BrowserWindow, ipcMain } = require('electron');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const readline = require('node:readline');
const path = require('node:path');
const fs = require('node:fs');
const { buildCore } = require('./build-openwrt-core');
const { parseProxyUri } = require('../shared/profile');
const root = path.resolve(__dirname, '..');
const version = process.argv[2] || '25.12.6';
if (!['24.10.4','25.12.6'].includes(version)) throw new Error('Expected a lab version');
const output = process.env.OBHOD_LAB_DIR || path.join(root,'artifacts/native-core/openwrt');
const tools = path.resolve(process.env.OBHOD_LAB_TOOLS || path.join(root,'.tmp/openwrt-tools'));
const legacy = path.resolve(process.env.OBHOD_LAB_BASELINE || path.join(root,'artifacts/native-core/baseline'));
const read = file => fs.readFileSync(path.resolve(root,file),'utf8');
const linux = file => process.platform === 'win32' ? file.replace(/^([A-Za-z]):/, (_,d) => '/mnt/'+d.toLowerCase()).replaceAll('\\','/') : file;
const lab = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'obhod-luci-'));
app.disableHardwareAcceleration();
app.setPath('userData',lab);
async function run() {
  const vm = process.env.OBHOD_VM;
  const arch = vm && process.env.OBHOD_VM_ARCH || 'amd64';
  if (!['amd64','arm64','mipsle'].includes(arch)) throw new Error('Invalid VM architecture');
  const labScript = vm ? 'openwrt-vm.py' : 'openwrt-lab.py';
  const command = ['python3',linux(path.join(root,'obhod-core/scripts',labScript)),linux(path.join(output,'linux-'+arch+'/obhod-core')),
    '--version',version,'--stdio','--tools',linux(tools),'--legacy',linux(path.join(legacy,'sing-box-linux-'+arch+'-lite'))];
  if (vm) {
    command.push('--packages',linux(path.join(vm,'openwrt')), '--agent',linux(path.join(vm,'guest-'+arch)), '--logs',linux(path.join(vm,'vm')), '--arch',arch,
      '--profile',process.env.OBHOD_VM_PROFILE || 'router','--ram',process.env.OBHOD_VM_RAM || '192');
    if (process.env.OBHOD_VM_QEMU) {
      const q=process.env.OBHOD_VM_QEMU;
      command.unshift('env','QEMU='+q+'/bin/qemu-system-x86_64','QB='+q+'/share/seabios/bios-256k.bin',
        'QL='+q+'/share/qemu','LD_LIBRARY_PATH='+q+'/lib/x86_64-linux-gnu');
    }
  }
  if (process.platform === 'win32') command.unshift('wsl.exe','-d','Ubuntu','-u','root','--');
  const p = spawn(command[0],command.slice(1),{ windowsHide:true,stdio:['pipe','pipe','inherit'] });
  const closed = once(p,'close');
  const lines = readline.createInterface({input:p.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const receive = async () => {
    const line = await lines.next();
    if (line.done) throw new Error('OpenWrt test environment exited');
    return JSON.parse(line.value).value;
  };
  let tail=Promise.resolve();
  const w = new BrowserWindow({show:false,width:1180,height:760,webPreferences:{sandbox:true,contextIsolation:true,backgroundThrottling:false,preload:path.join(__dirname,'native-luci-bridge.js')}});
  w.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  w.webContents.on('will-navigate', e=>e.preventDefault());
  ipcMain.handle('obhod-lab', (event,method,data) => {
    if (event.sender !== w.webContents || method === 'close') throw new Error('invalid lab request');
    return tail = tail.then(async () => {
      if (process.env.OBHOD_LAB_DEBUG) console.error('[lab]', method);
      p.stdin.write(JSON.stringify({method,data})+'\n');
      const answer=await receive();
      if (process.env.OBHOD_LAB_DEBUG && method==='status') {
        const {running,enabled,jobBusy,applyBusy,jobState,jobAction,error}=answer;
        console.error('[state]',JSON.stringify({running,enabled,jobBusy,applyBusy,jobState,jobAction,error}));
      }
      return answer;
    });
  });
  try {
    const fixture=await receive();
    if(vm) {
      fixture.profile=process.env.OBHOD_VM_PROFILE || 'router';
      fixture.stopOnly=process.env.OBHOD_VM_STOP_ONLY==='1';
    }
    fixture.nodes=fixture.links.map(url=>parseProxyUri(url));
    delete fixture.links;
    const web='openwrt/luci-app-obhod/htdocs/luci-static/resources/';
    const args=[read(web+'view/obhod/overview.js'),read(path.join(tools,'luci-'+version+'.js')),buildCore(),
      Buffer.from(read(web+'obhod/overview.css')).toString('base64'),fixture];
    const theme=read(path.join(tools,'luci-bootstrap-'+version+'.css'));
    await w.loadURL('data:text/html;charset=utf-8,'+encodeURIComponent('<!doctype html><html><style>'+theme+'</style><body></body></html>'));
    const result=await w.webContents.executeJavaScript('('+exercise.toString()+')(...'+JSON.stringify(args)+')');
    p.stdin.end('{"method":"close"}\n');
    const [code]=await closed;
    if(code!==0) throw new Error('lab cleanup failed');
    fs.writeFileSync(path.join(vm || output,(vm?'vm-luci-'+arch+'-':'luci-')+version+'.json'),JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify({version,result:result.result,download:result.download,background:result.background,live:result.liveStatus,returned:result.returned}));
    if (result.result !== 'PASS') throw new Error('Failed guest checks, see stop receipts and firewall windows');
  } finally {
    if(!p.stdin.destroyed && !p.stdin.writableEnded) p.stdin.end();
    await closed;
    w.destroy();
  }
}
app.on('window-all-closed',()=>{});
app.whenReady().then(async()=>{
  const timeout=setTimeout(()=>{console.error('lab timed out');app.exit(1);},process.env.OBHOD_VM ? 1800000 : 240000);
  try { await run(); app.exit(0); }
  catch (error) { console.error(error); app.exit(1); }
  finally { clearTimeout(timeout); }
});
app.on('quit',()=>{try{fs.rmSync(lab,{recursive:true,force:true,maxRetries:2});}catch{ /* Windows may still own the cache */ }});

async function exercise(source, runtime, coreSource, css, fixture) {
  const verify = (condition, message) => { if (!condition) throw new Error(message); };
  const call = window.lab;
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
  const report = { version: fixture.version, release: fixture.release, services: fixture.services };
  new Function(runtime)();
  window.L = window.LuCI.prototype;
  String.prototype.format = function(...args) { let i = 0; return this.replace(/%[sd]/g, () => String(args[i++])); };
  L.env.base_url = '/luci-static/resources';
  L.error = L.raise;
  L.Request.get = async url => ({ ok: true, url, text: () => coreSource });
  const core = await L.require('obhod.core');
  const dom = await L.require('dom');
  const E = (...args) => dom.create(...args);
  const rpc = { declare: spec => (...args) => call(spec.method, Object.fromEntries((spec.params || []).map((p, i) => [p, args[i]]))) };
  const fs = { read: path => call('read', path) };
  const uci = { load: async () => {}, get: () => 'UTC' };
  const view = { extend: obj => obj };
  let work, page;
  const notifications = [];
  const ui = { createHandlerFn: (owner, fn) => (...args) => {
    const target = args[0]?.currentTarget;
    if (target) target.disabled = true;
    work = Promise.resolve(fn.apply(owner, args)).finally(() => { if (target) target.disabled = false; });
    return work;
  }, showModal() {}, hideModal() {}, addNotification: (_, node) => notifications.push(node.textContent) };
  const pageL = { resource: name => name.endsWith('.css') ? 'data:text/css;base64,' + css : 'data:,' };
  const open = async () => {
    const init = new Function('view','rpc','fs','ui','poll','core','E','L','uci',source);
    page = init(view, rpc, fs, ui, { add() {} }, core, E, pageL, uci);
    document.body.replaceChildren(page.render(await page.load()));
  };
  const change = (field, value) => {
    const node = page[field];
    verify(!node.disabled, field + ' disabled');
    if (typeof value === 'boolean') node.checked = value;
    else node.value = value;
    node.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const applyBusy = 'Другая операция ещё выполняется.';
  const jobBusy = 'Другая операция Обхода ещё выполняется.';
  report.buttonContention = [];
  const click = async (button, attempt = 0) => {
    if (page.lastStatus.jobBusy || page.lastStatus.applyBusy) await sync();
    const node = page[button];
    verify(!node.disabled, button + ' disabled ' + page.statusDetail.textContent);
    const base = () => [page.nativeRevision, page.subscriptionRevision,
      page.lastStatus.running, page.lastStatus.enabled, page.backend.value].join('|');
    const original = base();
    work = null;
    node.click();
    verify(work, 'handler missing for ' + button);
    await work;
    // Both errors are explicit refusals before the corresponding operation
    // was accepted. Simulate another click only on the unchanged draft.
    // Never repeat a request on an IPC failure or an unrecognized error.
    if (attempt < 3 && notifications.length === 1 &&
        notifications[0] === (button === 'saveButton' ? applyBusy : jobBusy)) {
      report.buttonContention.push({ button, error: notifications.shift() });
      const draft = JSON.stringify(page.profile);
      await pause(250);
      await sync();
      verify(original === base() && draft === JSON.stringify(page.profile), 'draft changed while busy');
      if (button === 'saveButton') verify(page.dirty, 'rejected save discarded draft');
      return click(button, attempt + 1);
    }
    verify(!notifications.length, button + ' ' + notifications.join(', '));
  };
  const sync = async () => {
    const deadline = Date.now() + (fixture.vm ? 120000 : 45000);
    do {
      const state = await call('status');
      page.updateStatus(state);
      if (!state.jobBusy && !state.applyBusy && !page.subscriptionLoading) return state;
      // On a single emulated CPU, a busy loop of rpcd status invocations
      // competes with procd. The actual LuCI overview polls every 5s.
      await pause(fixture.vm ? 1500 : 100);
    } while (Date.now() < deadline);
    throw new Error('job did not finish');
  };
  // A subscription/list timer may claim the shared lease after the last
  // status sample. Retry only an explicit rejection before a job was queued.
  // Never repeat a rollback after an ambiguous reply.
  report.jobContention = [];
  const enqueue = async (method, data) => {
    for (let attempt = 0; attempt < 4; ++attempt) {
      await sync();
      const result = await call(method, data);
      if (result.ok) return;
      if (result.error !== jobBusy) {
        throw new Error('Job refused ' + method + ' ' + (result.error || 'unknown'));
      }
      report.jobContention.push(data?.action || method);
      await pause(250);
    }
    throw new Error('Job lease unavailable ' + method);
  };
  await open();
  const firstChoice = page.lastStatus.configured ? 'sing-box' : 'native';
  verify(page.backend.value === firstChoice && page.lastStatus.nativeInstalled, 'default backend');
  report.initialBackend = firstChoice;
  if (fixture.vm) verify(page.lastStatus.nativeWireguard===(fixture.profile==='full'),'Native capabilities differ from installed build');
  change('kernelList', 'native');
  page.profile.tunnels = fixture.nodes;
  page.profile.routing.activeTunnelId = fixture.nodes[0].id;
  page.subscription = { url: fixture.url, tunnelIds: fixture.nodes.map(t => t.id), intervalHours: 1, autoUpdate: true };
  page.renderTunnels();
  page.group.checked = false;
  page.verboseLogs.checked = true;
  page.testUrl.value = 'http://198.51.100.77:8443/probe';
  page.dnsEnabled.checked = true;
  page.dnsProtocol.value = 'https';
  page.dnsServer.value = '198.51.101.53';
  page.dnsPath.value = '/dns-query';
  page.dnsPoolMode.value = 'single';
  page.manageDns.checked = true;
  page.strictDns.checked = true;
  page.ipv6.checked = true;
  page.domainText.value = 'example.org';
  page.cidrText.value = '198.51.100.0/24';
  page.remoteText.value = ['/list.json','/site.srs'].map(path=>new URL(path,fixture.url).href).join('\n');
  page.interfaces.value = 'br-lan';
  await click('saveButton');
  verify(!page.lastStatus.running && !page.lastStatus.enabled && page.lastStatus.backend === 'native', 'offline save');
  report.offlineSave = true;
  await click('serviceButton');
  const started = await sync();
  verify(started.running, 'start failed ' + started.error + ' ' + started.jobMessage);
  const first = await call('probe', 'A');
  function stopConfirmed(receipt) {
    const trace = receipt.timeline;
    const key = '/sys/class/net/obhod-tun/ifindex';
    if (!receipt.ok || !Array.isArray(trace) || trace.length < 2) return false;
    const final = trace.at(-1);
    const firstDown = trace.findIndex(row => row[key] === false);
    return final.atReturn === true && final[key] === false &&
      final.atMs >= receipt.killToCallMs + receipt.durationMs &&
      trace.slice(firstDown).every(row => !(key in row) || row[key] === false);
  }
  if (fixture.stopOnly) {
    await call('crashStop');
    for (const order of ['stopImmediate', 'stopRespawn']) {
      await open();
      await sync();
      await click('serviceButton');
      verify((await sync()).running, 're-enable failed before ' + order);
      await call('probe','A');
      await call(order);
    }
    const end = await call('stopReport');
    return {result:end.stops.every(stopConfirmed) ? 'PASS' : 'FAIL', stopOnly:true, ...report, ...end};
  }
  const constant = snapshot => {
    verify(first.core.pid === snapshot.core.pid && first.core.started === snapshot.core.started && first.ifindex === snapshot.ifindex, 'core or TUN replaced');
  };
  const before = JSON.parse(await fs.read('/etc/obhod/settings.json'));
  verify(await call('hold','A') === 65536, 'first chunk');
  if (fixture.vm) {
    verify(first.core.managed, 'Native was started without profile coordination');
    report.rawConflict = await call('rawConflict');
    verify(report.rawConflict.code === 'conflict','raw CLI bypassed the client journal');
  }
  change('active',fixture.nodes[1].id);
  await click('saveButton');
  const second = await call('probe','B');
  constant(second);
  verify(second.core.generation === first.core.generation + 1 && second.core.oldFlows >= 1, 'one retained generation');
  report.liveStatus = page.nativeStatus.textContent;
  verify(report.liveStatus.includes(second.core.active), 'UI active revision');
  const activity = (await call('logs')).text;
  verify(activity.includes('Ядро готово') && activity.includes('Новое поколение') && !activity.includes(fixture.url), 'Native activity missing or unsafe');
  verify((await call('clearLogs')).ok && (await call('logs')).text === '', 'Native logs not cleared');
  report.activity = true;
  await call('feed','bad');
  let state = await sync();
  report.rejected = page.subscriptionStatus.textContent;
  verify(state.subscriptionState === 'error' && report.rejected.includes('Некорректный список'), 'missing visible rejection ' + report.rejected);
  constant(await call('probe','B'));
  report.download = await call('release');
  let stale;
  for (let attempts=0; attempts<3; attempts++) {
    await sync();
    stale = await call('apply',{ settings:JSON.stringify(before),start:false });
    if(stale.ok || stale.error !== applyBusy) break;
    // procd can concurrently run interface recovery. A lock refusal is
    // safe, but does not prove that the revision comparison also works.
    report.busyRejections=(report.busyRejections || 0)+1;
    constant(await call('probe','B'));
  }
  verify(!stale.ok && stale.error.includes('изменился'), 'stale write ' + JSON.stringify(stale));
  report.stale = stale.error;
  const mtime = await call('state');
  page.markDirty();
  await click('saveButton');
  verify(JSON.stringify(mtime) === JSON.stringify(await call('state')), 'noop rewrote settings or journal');
  report.noop = true;
  report.lists = await call('refreshLists');
  await sync();
  await call('reload');
  constant(await call('probe','B'));
  await call('feed','missing');
  state = await sync();
  report.missing = page.subscriptionStatus.textContent;
  verify(state.subscriptionState === 'error' && report.missing.includes('исчез'), 'selected ID removed ' + report.missing);
  constant(await call('probe','B'));
  await call('hold','B');
  await call('feed','swap');
  state = await sync();
  verify(state.subscriptionState === 'done' && !state.subscriptionPending, 'refresh failed ' + state.subscriptionMessage);
  verify(page.active.value === fixture.nodes[1].id, 'stable ID lost');
  constant(await call('probe','A'));
  report.background = await call('release');
  await call('feed','normal');
  state = await sync();
  verify(state.subscriptionState === 'done', 'restore failed');
  constant(await call('probe','B'));
  await enqueue('diagnose');
  await sync();
  report.diagnostics = (await call('diagnostics')).checks;
  verify(report.diagnostics.length === 8 && report.diagnostics.every(c => c.ok), JSON.stringify(report.diagnostics));
  await enqueue('service',{action:'native-rollback'});
  await sync();
  constant(await call('probe','A'));
  await enqueue('service',{action:'native-rollback'});
  await sync();
  constant(await call('probe','B'));
  await open();
  change('active',fixture.nodes[0].id);
  change('strictDns',false);
  await click('saveButton');
  const pending = await call('probe','B');
  constant(pending);
  verify(pending.core.pending && page.nativeStatus.textContent.includes(pending.core.pending), 'missing pending');
  report.pending = page.nativeStatus.textContent;
  await call('crash');
  const recovered = await call('probe','B');
  verify(recovered.core.pending === pending.core.pending, 'pending activated automatically');
  verify(recovered.core.pendingRestart?.includes('tun.strictDns'), 'lost pending restart reason after crash');
  await call('boot');
  await call('probe','B');
  await open();
  await sync();
  await click('restartButton');
  state = await sync();
  verify(state.running && !state.nativePending, 'manual restart failed ' + state.jobMessage);
  await call('probe','A');
  await enqueue('service',{action:'native-rollback'});
  verify((await sync()).nativePending,'rollback requires restart');
  await call('probe','A');
  await enqueue('service',{action:'native-rollback'});
  verify(!(await sync()).nativePending,'failed to discard pending rollback');
  report.restartRollback = true;
  await open();
  await click('serviceButton');
  state = await sync();
  verify(!state.enabled && !state.running, 'stop failed ' + state.jobMessage + ' ' + state.error);
  await click('serviceButton');
  verify((await sync()).running, 're-enable failed');
  report.stoppedAfterCrash = await call('crashStop');
  if (fixture.vm) {
    for (const order of ['stopImmediate', 'stopRespawn']) {
      await open();
      await sync();
      await click('serviceButton');
      verify((await sync()).running, 're-enable failed before ' + order);
      await call('probe','A');
      verify(await call(order), 'service not stopped ' + order);
    }
  }
  await call('installLegacy');
  await open();
  const saved = JSON.stringify(page.profile);
  const late = JSON.parse(await fs.read('/etc/obhod/settings.json'));
  delete late.backend;
  delete late.nativeRevision;
  const refused = await call('apply',{settings:JSON.stringify(late),start:false});
  verify(!refused.ok && refused.error.includes('изменился'),'stale legacy switch overwrote Native');
  report.staleBackend=true;
  change('kernelList','sing-box');
  await click('saveButton');
  await open();
  verify(page.backend.value === 'sing-box' && JSON.stringify(page.profile) === saved, 'profile changed on return');
  report.returned = page.lastStatus.version;
  if (fixture.vm) {
    report.journalRetired=await call('retired');
    verify(report.journalRetired,'obsolete Native journal');
    await sync();
    await click('serviceButton');
    const legacy = await sync();
    verify(legacy.running, 'legacy start ' + legacy.error + ' ' + legacy.jobMessage);
    report.legacyTraffic = await call('legacyTraffic','A');
    await click('serviceButton');
    verify(!(await sync()).enabled, 'legacy stop');
  }
  const end = await call('finish');
  const ok = !fixture.vm || end.vm.stopOrders.length === 3 && end.vm.stopOrders.every(stopConfirmed) &&
    end.vm.firewallOnly.windows.every(w => w.result === 'PASS');
  return {result:ok ? 'PASS' : 'FAIL', ...report, ...end};
}
