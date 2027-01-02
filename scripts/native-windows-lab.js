// SPDX-License-Identifier: Apache-2.0
// Run only from unpackaged Electron. The real main/preload/renderer and the
// Windows executable are used, with a fresh userData. The separate VM-only
// mode is guarded and intentionally changes the disposable guest's network.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { spawn, execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const archive = process.env.OBHOD_TEST_ASAR && path.resolve(process.env.OBHOD_TEST_ASAR);
const { parseProxyUri, validateConfig } = require(path.join(archive || path.join(__dirname,'..'),'shared','profile'));

const binary = path.resolve(process.env.OBHOD_NATIVE_BINARY || 'artifacts/native-switch/final/full/windows-amd64/obhod-core.exe');
const proxyBinary = process.env.OBHOD_NATIVE_PROXY_BINARY && path.resolve(process.env.OBHOD_NATIVE_PROXY_BINARY);
const servers = [], seen = [];
const proxyMode = process.env.OBHOD_LAB_PROXY === 'mock';
const vmTun = process.argv.includes('--dedicated-vm-tun');
const vmTarget = '198.51.100.77';
function vmAdapter() {
  assert.ok(vmTun);
  const index = Number(execFileSync('powershell.exe', ['-NoProfile','-NonInteractive','-Command',
    "(Get-NetAdapter -IncludeHidden -Name 'obhod-tun' -ErrorAction Stop).ifIndex"],
  { windowsHide:true, timeout:10000, encoding:'utf8' }).trim());
  assert.ok(Number.isInteger(index) && index > 0);
  return index;
}
// Never touch WinINet even if a UI change unexpectedly selects system proxy.
const proxy = {
  enabled: null, writes: 0, restores: 0,
  hasBackup() { return this.enabled !== null; },
  async enable(value) {
    assert.ok(proxyMode);
    if (this.enabled === null) { this.enabled = value; this.writes++; }
    assert.equal(value, this.enabled);
  },
  async check(value) { assert.equal(value, this.enabled); },
  async restore() { if (this.enabled !== null) { this.enabled = null; this.restores++; } }
};
let port, a, b, body, feed, release, arrived, control;
const routeLedger = [];
let remote = JSON.stringify({version:3,rules:[{domain:['download.lab.test']}]});
const hosts=['download.lab.test','v2.lab.test','re7.invalid'];
if (vmTun) hosts.push(vmTarget);
const data = Buffer.from(Array.from({ length: 256 }, (_, i) => i).flatMap(i => Array(8192).fill(i)));
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(test, hint, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await test()) return;
    await pause(50);
  }
  throw new Error('Timeout: ' + hint);
}
async function listen(server) {
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  return server.address().port;
}
async function freePort() {
  const server = http.createServer();
  const value = await listen(server);
  server.close();
  return value;
}
async function exitNode(label) {
  const controller = http.createServer();
  const origin = http.createServer((req,res) => {
    if (!hosts.includes(req.headers.host.replace(/:80$/,''))) { res.writeHead(404).end(); return; }
    seen.push({ label, resource:req.url });
    const slow = req.url === '/large';
    res.writeHead(200, { 'X-Exit': label, 'Content-Length': slow ? data.length : 1, Connection: 'close' });
    if (slow) {
      res.write(data.subarray(0,65536));
      release = () => { release = null; res.end(data.subarray(65536)); };
    } else res.end(label);
  });
  controller.on('connect',(req,socket,head) => {
    if (!hosts.some(host=>req.url===host+':80')) { socket.destroy(); return; }
    socket.write('HTTP/1.1 200 OK\r\n\r\n');
    if (head.length) socket.unshift(head);
    origin.emit('connection',socket);
  });
  servers.push(controller);
  return listen(controller);
}
function request(resource, expected, host='download.lab.test') {
  return new Promise((resolve,reject) => {
    const index = seen.length;
    const direct = expected === 'D';
    if (direct) host = '127.0.0.1:'+control;
    const directTun = vmTun && host === 'download.lab.test';
    const target = directTun ? { host:vmTarget, port:80, path:'/'+resource } :
      { host:'127.0.0.1', port, path:'http://'+host+'/'+resource };
    const req = http.get({ ...target, headers:{Host:host}, agent:false, timeout:30000 }, res => {
      const bytes = [];
      res.on('data',v => {
        bytes.push(v);
        if (resource==='large') arrived += v.length;
      });
      res.on('error',reject);
      res.on('end',() => {
        try {
          assert.equal(res.statusCode,200);assert.equal(res.headers['x-exit'],expected);
          assert.deepEqual(seen[index], {label:expected, resource:'/'+resource});
          if (resource !== 'large') assert.equal(Buffer.concat(bytes).toString(), expected);
          resolve(Buffer.concat(bytes));
        } catch (error) { reject(error); }
      });
    });
    req.on('error',reject);req.on('timeout',()=>req.destroy(new Error('download timeout')));
  });
}
async function setup(store) {
  assert.ok(fs.existsSync(binary));
  assert.equal(process.platform,'win32');
  if (vmTun) {
    assert.ok(!proxyMode && process.env.OBHOD_NATIVE_VM_REPORT);
    // Recheck inside the UI test. A command-line switch alone must never
    // start the real adapter on the workstation.
    assert.equal(fs.readFileSync('C:\\ObhodNativeLab\\dedicated.txt','utf8').replace(/^\uFEFF/,'').trim(),
      'OBHOD DISPOSABLE WINDOWS VM');
    execFileSync(process.env.OBHOD_NATIVE_VM_PYTHON, [path.join(__dirname,'../obhod-core/scripts/windows-vm.py'),
      binary,'check-vm'], {windowsHide:true,timeout:60000});
  }
  a = await exitNode('A'); b = await exitNode('B'); port = await freePort();
  const direct = http.createServer((req,res) => {
    seen.push({ label:'D', resource:req.url });
    res.writeHead(200, {'X-Exit':'D','Content-Length':1, Connection:'close'}).end('D');
  });
  servers.push(direct);
  control = await listen(direct);
  const srs = Buffer.from(fs.readFileSync(path.join(__dirname,'../obhod-core/testdata/destinations.srs.b64'),'ascii'),'base64');
  const lists = http.createServer((req,res)=>res.end(req.url==='/site.srs'?srs:remote));
  servers.push(lists);
  const source = 'http://127.0.0.1:' + await listen(lists);
  body = value => 'http://reader:dummy-only@127.0.0.1:'+value+'#Managed';
  const tunnels = [{ ...parseProxyUri('http://127.0.0.1:'+a+'#A'), id:'manual-a' },
    { ...parseProxyUri(body(b)), id:'managed-b' }];
  const profile = validateConfig({ tunnels, routing: {
    activeTunnelId:'manual-a', trafficMode:vmTun ? 'tun' : proxyMode ? 'system-proxy':'local-proxy', listenPort:port, presetIds:[], onboardingCompleted:true,
    autoCheckUpdates:false, enableDiagnostics:true, testUrl:'http://download.lab.test/check',
    localLists:vmTun ? [{id:'vm',name:'VM',enabled:true,domains:[],cidrs:[vmTarget+'/32']}] : [],
    remoteLists:[{id:'fixture',name:'Lab',url:source+'/list.json'},{id:'srs',name:'Binary',url:source+'/site.srs'}]
  } });
  store.save(profile,{url:'https://subscription.invalid/fixture',ids:['managed-b'],revision:'fixture',interval:0,checkedAt:0,nextAt:0});
  feed = 'not-a-valid-protocol://dummy-only';
}
async function protectedRecovery(service, store) {
  const safe = require('electron').safeStorage;
  assert.ok(safe.isEncryptionAvailable());
  const dir = fs.mkdtempSync(path.join(path.dirname(store.filePath), 'recovery-'));
  const isolated = new store.constructor(dir, safe);
  const options = { store:isolated, userDataPath:dir, resourcesPath:path.dirname(binary),
    appPath:dir, binary, proxyBinary, proxy, onEvent(){} };
  const filename = path.join(dir, 'backend.json');
  const fresh = new service.constructor(options);
  assert.equal(fresh.backend, 'native');
  assert.equal(fresh.native.client.binary(), binary);
  assert.equal((await fresh.inspect()).nativeFlavor, 'full');
  assert.deepEqual(JSON.parse(fs.readFileSync(filename)), {backend:'native',flavor:'full'});
  isolated.save(store.read(true).profile);
  assert.equal(new service.constructor(options).backend, 'native');
  // The pre-flavor format must remain readable after an upgrade.
  fs.writeFileSync(filename,JSON.stringify({backend:'native'}));
  const loaded = new service.constructor(options);
  assert.equal(loaded.backend,'native');
  assert.equal(loaded.native.client.flavor,'full');
  const backend = loaded.native;
  backend.client.state = async () => ({active:'r1'});
  const {profile,subscription} = store.read(true);
  const before = {active:'r0',session:'test'};
  isolated.save(profile,subscription,before);
  const original = fs.readFileSync(isolated.filePath);
  const next = structuredClone(profile);
  next.routing.activeTunnelId = 'managed-b';
  const record = isolated.encode(next,subscription,{
    active:'r1',session:'test',previous:isolated.protect({profile,subscription})
  });
  const valid = JSON.stringify({before,stored:record});
  assert.ok(!original.includes('dummy-only') && !valid.includes('dummy-only'));
  let rejected = 0;
  for (const key of ['tunnelsProtected','routingProtected','subscriptionProtected','previous']) {
    const corrupt = structuredClone(record);
    const item = key === 'previous' ? corrupt.native : corrupt;
    item[key] = Buffer.from(item[key],'base64').subarray(0,16).toString('base64');
    const raw = JSON.stringify({before,stored:corrupt});
    fs.writeFileSync(backend.intent,raw);
    await assert.rejects(backend.recover(),/журнал оставлены без изменений/);
    assert.ok(original.equals(fs.readFileSync(isolated.filePath)));
    assert.equal(fs.readFileSync(backend.intent,'utf8'),raw);
    rejected++;
  }
  fs.writeFileSync(backend.intent,valid);
  await backend.recover();
  assert.ok(!fs.existsSync(backend.intent));
  const restored = isolated.read(true);
  assert.deepEqual(restored.profile,next);
  assert.deepEqual(restored.subscription,subscription);
  assert.deepEqual(backend.unpack(restored.native.previous).profile,profile);
  for (const file of [filename,isolated.filePath]) fs.unlinkSync(file);
  fs.rmdirSync(dir);
  return {safeStorage:true,marker:'fixture',rejected,restored:true,oldFlavor:'full'};
}
async function run({mainWindow,service,subscriptions,store,recovery,selectNativeNode}) {
  // Both backends must use this isolated fixture, including the first
  // launch after switching back from the proxy-only Native binary.
  if (!vmTun) {
    assert.equal(service.native.proxy,proxy);
    service.legacy.proxy=proxy;
  }
  const cli = async (node,base) => {
    const entry = archive ? path.join(__dirname,'native-asar-lab.js') : '.';
    const flags = process.argv.includes('--public-release') ? ['--public-release'] : [];
    const child=spawn(process.execPath,[entry,'--native-ui-lab',...flags,'--native-select='+node,'--native-base='+base],{
      windowsHide:true,timeout:30000,env:{...process.env,OBHOD_NATIVE_LAB_DIR:service.native.userDataPath},stdio:['ignore','ignore','pipe']
    });
    let err='';
    child.stderr.on('data',b=>{err+=b.toString().slice(0,512);});
    const [code]=await once(child,'close');
    assert.equal(code,0,err);
  };
  const raw = async base => {
    const child=spawn(binary,['apply','-ipc',service.native.client.ipc],{windowsHide:true});
    const done=once(child,'close');
    let out='';
    child.stdout.on('data',b=>{out+=b;});
    child.stdin.end(JSON.stringify({schema:1,revision:'uncoordinated',base,listen:'127.0.0.1:'+port,final:'block'}));
    const [code]=await done;
    assert.equal(code,3);
    assert.equal(JSON.parse(out).error.path,'profile');
  };
  const js = source => mainWindow.webContents.executeJavaScript(source);
  const click = id => js(`document.getElementById('${id}').click()`);
  const select = (key, id='backendChoice') => js(`{const v=document.getElementById('${id}'); if (v.disabled || v.querySelector('[value="${key}"]').disabled) throw Error('Unavailable choice'); v.value='${key}'; v.dispatchEvent(new Event('change',{bubbles:true}));}`);
  // Exercise recovery through IPC independently of the core picker.
  const rollback = () => js(`(async () => {
    const result = await window.obhod.rollback();
    config = result.profile; displayBackend(result.status); renderAll();
    renderSubscription(await window.obhod.subscriptionStatus());
  })()`);
  const snapshot = async name => {
    if (!process.env.OBHOD_NATIVE_UI_DIR || vmTun) return;
    await until(()=>js("!$('toast').className"), 'notification expired');
    await js("new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))");
    await pause(220);
    const page = await mainWindow.webContents.capturePage(undefined,{stayHidden:true,stayAwake:true});
    assert.ok(!page.isEmpty());
    const folder = path.resolve(process.env.OBHOD_NATIVE_UI_DIR);
    fs.mkdirSync(folder,{recursive:true});
    fs.writeFileSync(path.join(folder, name+'.png'), page.toPNG());
  };
  const status = async () => (await service.inspect()).native;
  const synchronized = async step => {
    const fromUI=await js('[config.profileRevision,config.subscriptionRevision]');
    const actual=subscriptions.view();
    assert.deepEqual(fromUI,[actual.profileRevision,actual.subscriptionRevision],step+' render differs from store');
  };
  const debug = async () => js(`[document.getElementById('toast').textContent, document.getElementById('nativeStatus').textContent, document.getElementById('homeIssue').textContent,document.querySelectorAll('.pick').length]`);
  const report = { platform:[os.platform(),os.arch(),os.release()].join('-'), electron:process.versions.electron,
    binary:digest(fs.readFileSync(binary)), seen, routeLedger, host:archive ? 'electron-asar' : 'electron-source' };
  // The production renderer must never schedule a public IP lookup or a
  // diagnostic route probe. Catch the real IPC calls before any network I/O.
  const diagnosticCounts = { ip:0, route:0, dns:0 };
  const expected = { ip:0, route:0, dns:0 };
  const diagnosticRuns = [];
  if (archive && !vmTun) {
    const { ipcMain } = require('electron');
    for (const [channel, key, sample] of [
      ['network:public-ip','ip','192.0.2.41'],
      ['engine:connection-info','route',{name:'Lab route',host:'192.0.2.25',type:'socks',latency:17,available:true}],
      ['dns:test','dns',{address:'192.0.2.80',latency:21}]
    ]) {
      ipcMain.removeHandler(channel);
      ipcMain.handle(channel, () => { diagnosticCounts[key]++; return sample; });
    }
  }
  const checkDiagnostics = async backend => {
    if (!archive || vmTun) return;
    // Cover both old delayed startup callbacks and the old 10-second poll.
    await pause(11000);
    const automatic = { ...diagnosticCounts };
    await click('runDiagnostics');
    await until(() => js("!$('runDiagnostics').disabled"), 'manual diagnostics');
    const manual = { ...diagnosticCounts };
    diagnosticRuns.push({backend,automatic,manual});
    fs.writeFileSync(path.join(process.env.OBHOD_NATIVE_UI_DIR,'diagnostic-calls.json'),JSON.stringify(diagnosticRuns));
    for (const key of Object.keys(expected)) {
      assert.equal(automatic[key], expected[key], backend+' scheduled '+key+' diagnostics');
      assert.equal(manual[key], ++expected[key], backend+' manual '+key+' count');
    }
    assert.ok(await js("$('homePublicIp').textContent==='192.0.2.41' && $('homeLatency').textContent==='17 мс'"));
    report.diagnostics = diagnosticRuns;
  };
  const firstFlow = async (label,exit,expected) => {
    const index = seen.length;
    await request(label,exit);
    const actual = await status();
    assert.equal(actual.pid,expected.pid);
    assert.equal(actual.started,expected.started);
    assert.equal(actual.active,expected.active);
    assert.equal(actual.active,store.read(true).native.active);
    assert.equal(seen.length,index+1);
    routeLedger.push({label,index,exit,active:actual.active,generation:actual.generation,pid:actual.pid});
  };
  try {
    if (archive) {
      service.legacy.resourcesPath = path.dirname(archive);
      const legacy = path.join(path.dirname(archive),'runtime','sing-box.exe');
      assert.equal(await service.legacy.findBinary(),legacy);
      report.legacySha256 = digest(fs.readFileSync(legacy));
      report.asarSha256 = digest(require('original-fs').readFileSync(archive));
    }
    report.protectedRecovery = await protectedRecovery(service,store);
    await until(()=>!service.busy && js("typeof config !== 'undefined' && config?.tunnels?.length === 2 && document.querySelectorAll('.pick').length===2"),'renderer');
    assert.equal(service.backend,'sing-box');
    await js("showView('settings');showSettingsPane('core')");
    assert.ok(await js("$('nativeDetails').hidden && $('settings-core').querySelectorAll('select').length===1 && !$('backendChoice').disabled && !$('coreSource').closest('section').hidden"));
    await snapshot('sing-box');
    const original = fs.readFileSync(store.filePath);
    await select('native');
    await until(()=>js("backend==='native' && !checkingCore"),'native selection');
    assert.ok(await js("!$('nativeDetails').hidden && $('backendChoice').value==='native' && !$('nativeRollback') && $('coreSource').closest('section').hidden"));
    assert.equal(service.native.client.binary(),binary);
    if (proxyBinary && !vmTun) {
      await select('native-proxy');
      await until(()=>js("nativeFlavor==='proxy' && !checkingCore"),'proxy selection');
      assert.deepEqual(JSON.parse(fs.readFileSync(service.file,'utf8')),{backend:'native',flavor:'proxy'});
      assert.equal(service.native.client.binary(),proxyBinary);
      if (!proxyMode) {
        await select('native');
        await until(()=>js("nativeFlavor==='full' && !checkingCore"),'full selection');
        assert.deepEqual(JSON.parse(fs.readFileSync(service.file,'utf8')),{backend:'native',flavor:'full'});
      }
    }
    assert.deepEqual(fs.readFileSync(store.filePath),original);
    report.flavor=service.native.client.flavor;
    report.binary=digest(fs.readFileSync(service.native.client.binary()));
    assert.equal(await js("$('backendChoice').value"),report.flavor==='proxy'?'native-proxy':'native');
    await snapshot(report.flavor+'-off');
    await click('powerButton');
    await until(()=>js("running && !$('powerButton').disabled"),'launch');
    assert.ok(await js("$('backendChoice').disabled && !$('nativeRollback')"));
    assert.equal(service.process.spawnfile,proxyMode && proxyBinary ? proxyBinary : binary);
    await snapshot(report.flavor+'-on');
    const first = await status(); report.before = first;
    assert.ok((await js("$('nativeRevisions').textContent")).includes(first.active));
    if (vmTun) { report.mode='tun';report.ifIndex=vmAdapter(); }
    await firstFlow('initial','A',first);
    await firstFlow('direct-control','D',first);
    await assert.rejects(service.choose('sing-box'),/отключите/);
    arrived = 0;
    const large = request('large','A');large.catch(()=>{});
    await until(()=>release && arrived===65536,'first 64 KiB from A');
    await Promise.all([raw(first.active),js(`showView('settings');showSettingsPane('tunnels');document.querySelector('.server-row:has(.auto-member[value="managed-b"]) .pick').click()`)]);
    report.rawConflict=true;
    await until(()=>js("!applyingRules && config.routing.activeTunnelId==='managed-b' && !routingSaveDirty"),'save B');
    const second = await status(); report.after = second;
    assert.equal(first.pid,second.pid);assert.equal(first.started,second.started);
    if (vmTun) assert.equal(vmAdapter(),report.ifIndex);
    assert.equal(second.generation, first.generation+1);assert.ok(second.oldFlows>=1);
    await firstFlow('new','B',second);
    await until(()=>js("$('log').textContent.includes('Новое поколение')"),'Native diagnostic event');
    const log = await js("$('log').textContent");
    assert.equal(log.split('Новое поколение').length,2);
    assert.ok(!log.includes('dummy-only'));
    report.activity=true;
    recovery.recoveryDelay=25;
    for (const signal of [()=>recovery.handleResume(),()=>{recovery.handleNetworkChange(false);recovery.handleNetworkChange(true);}]) {
      signal();
      await until(()=>!recovery.timer && !recovery.recoveryPromise && !service.busy,'resume');
      assert.equal((await status()).pid,first.pid);
      assert.equal((await status()).generation,second.generation);
      assert.equal(recovery.crashAttempts,0);
    }
    report.resume = true;
    await click('refreshSubscription');
    await until(()=>js("$('subscriptionStatus').textContent.includes('строке 1')"),'broken subscription reason');
    assert.equal((await status()).active, second.active);
    await firstFlow('after-error','B',second);
    if (vmTun) assert.equal(vmAdapter(),report.ifIndex);
    release();
    assert.equal(digest(await large),digest(data));
    report.download = { exit:'A', beforeSave:65536, bytes:data.length,sha256:digest(data) };
    report.reason = await js("$('subscriptionStatus').textContent");
    assert.ok(!report.reason.includes('dummy-only'));
    await js("showView('settings');showSettingsPane('core')");
    await rollback();

    await until(()=>!service.busy && js("config.routing.activeTunnelId==='manual-a'"),'manual rollback');
    const manualBack = await status();
    assert.equal(manualBack.generation,second.generation+1);
    assert.equal(manualBack.pid,first.pid);
    assert.equal(manualBack.started,first.started);
    await firstFlow('manual-rollback','A',manualBack);
    await selectNativeNode(subscriptions.view(),'managed-b');
    await until(()=>js("config.routing.activeTunnelId==='managed-b'"),'restored B before subscription');
    const preRefresh = await status();
    assert.equal(preRefresh.generation,manualBack.generation+1);
    await firstFlow('pre-refresh','B',preRefresh);
    arrived = 0;
    const heldB = request('large','B');heldB.catch(()=>{});
    await until(()=>release && arrived===65536,'first 64 KiB from B');
    feed=body(a);
    // Run the actual scheduler, advancing only the subscription clock.
    const saved=store.read(true);
    store.save(saved.profile,{...saved.subscription,interval:1,nextAt:1},saved.native);
    subscriptions.schedule();
    await until(()=>!subscriptions.busy && store.load().tunnels[1].serverPort===a,'background rotation');
    const refreshed=await status();
    assert.equal(refreshed.pid,first.pid);assert.equal(refreshed.generation,preRefresh.generation+1);
    assert.equal(refreshed.started,first.started);assert.ok(refreshed.oldFlows>=1);
    await firstFlow('rotated','A',refreshed);
    if (vmTun) assert.equal(vmAdapter(),report.ifIndex);
    release();
    assert.equal(digest(await heldB),digest(data));
    report.backgroundDownload = { exit:'B', beforeRefresh:65536, bytes:data.length,sha256:digest(data) };
    report.refreshed=refreshed;
    const oldEdit=store.read().native.edit;
    const stale=subscriptions.refresh();
    await stale;
    assert.equal(store.read().native.edit,oldEdit);
    const before=fs.statSync(store.filePath).mtimeMs;
    const v=subscriptions.view();
    await service.apply(v,{edit:v.profileRevision});
    assert.equal(fs.statSync(store.filePath).mtimeMs,before);
    assert.equal((await status()).generation,refreshed.generation);
    const rotated = store.read(true);
    feed = 'not-a-valid-protocol://dummy-only';
    store.save(rotated.profile,{...rotated.subscription,interval:1,nextAt:1},rotated.native);
    subscriptions.schedule();
    await until(()=>!subscriptions.busy && subscriptions.status().subscription.failed,'rejected background subscription');
    await firstFlow('invalid-rotation','A',refreshed);
    feed=body(a);
    await js("showView('settings');showSettingsPane('core')");
    await rollback();

    await until(()=>store.load().tunnels[1].serverPort===b && !service.busy,'rollback');
    const reverted = await status();
    assert.equal(reverted.generation,refreshed.generation+1);
    assert.equal(reverted.pid,first.pid);
    await firstFlow('rollback','B',reverted);
    // The previous subscription was already overdue when we took its snapshot.
    // Undo must not trigger an immediate scheduled redo one second later.
    await pause(1500);
    assert.equal(store.load().tunnels[1].serverPort,b,'rollback undone by scheduler');
    await request('binary','B','re7.invalid');
    const orig=await status();
    const originalProfile=subscriptions.view();
    await cli('manual-a',orig.active);
    await until(()=>!service.busy && store.load().routing.activeTunnelId==='manual-a','CLI switch');
    await until(()=>js("config.routing.activeTunnelId==='manual-a'"),'CLI reflected in UI');
    const selected=await status();
    assert.equal(selected.pid,first.pid);
    assert.equal(selected.generation,orig.generation+1);
    await request('cli','A');
    await assert.rejects(selectNativeNode(originalProfile,'managed-b'),/изменились/);
    await cli('managed-b',orig.active);
    await until(()=>js("$('log').textContent.includes('Настройки уже изменились')"),'stale CLI rejection');
    assert.equal((await status()).active,selected.active);
    await selectNativeNode(subscriptions.view(),'managed-b');
    await until(()=>js("config.routing.activeTunnelId==='managed-b'"),'tray reflected in UI');
    await synchronized('tray');
    await firstFlow('tray','B',await status());
    report.cliAndTray=true;
    const cache=service.native.rules.directory;
    const file=path.join(cache,fs.readdirSync(cache).find(f=>f.endsWith('.json')));
    const active=await status(), edit=store.read().native.edit;
    const working=fs.readFileSync(file,'utf8');
    fs.utimesSync(file,1,1);
    remote='{"version":3,';
    await assert.rejects(service.native.refreshLists());
    assert.equal((await status()).active,active.active);
    assert.equal(fs.readFileSync(file,'utf8'),working);
    await request('bad-list','B');
    remote=JSON.stringify({version:3,rules:[{domain:['download.lab.test','v2.lab.test']}]});
    await service.native.refreshLists();
    const changedList=await status();
    assert.equal(changedList.pid,active.pid);
    assert.equal(changedList.generation,active.generation+1);
    assert.equal(store.read().native.edit,edit);
    await request('new-list','B','v2.lab.test');
    report.lists={samePath:true,malformedRejected:true,srs:true,generation:changedList.generation};
    const beforeRestart=await status();
    const nextPort=await freePort();
    await js(`$('listenPort').value='${nextPort}';$('listenPort').dispatchEvent(new Event('input',{bubbles:true}));$('activeTunnel').value='manual-a';setRoutingDirty(true);$('saveRouting').click()`);
    await until(()=>js("!applyingRules && $('nativeStatus').textContent.includes('Требуется перезапуск')"),'restart_required');
    report.pending=await status();
    assert.ok((await js("$('nativeRevisions').textContent")).includes(report.pending.pending));
    assert.equal(report.pending.active,beforeRestart.active);assert.equal(report.pending.pid,first.pid);
    await request('pending-still','B');
    await synchronized('pending');
    recovery.crashDelays=[100,300,500];
    service.process.kill();
    await until(()=>service.native.ready && service.process && service.process.pid!==first.pid && !service.busy,'crash recovery');
    const recovered=await status();
    if (proxyMode) { assert.equal(proxy.enabled,port);assert.equal(proxy.writes,1);assert.equal(proxy.restores,0); }
    assert.equal(recovered.active,report.pending.active);assert.equal(recovered.pending,report.pending.pending);
    assert.ok(recovered.pendingRestart.includes('listen'));
    await request('recovered','B');
    report.recovered=recovered;
    await until(()=>js('running && !applyingRules'),'running');
    await synchronized('recovered');
    await click('powerButton');
    await until(()=>js("!running && !$('powerButton').disabled"),'stop');
    await synchronized('stopped');
    await click('powerButton');
    await until(()=>js("running && !$('powerButton').disabled"),'restart');
    port=nextPort;
    const confirmed=await status();
    assert.equal(confirmed.active,report.pending.pending);assert.ok(!confirmed.pending);
    await request('confirmed','A'); report.confirmed=confirmed;
    await rollback();
    await until(()=>store.read(true).native.pending && !service.busy,'pending rollback');
    assert.equal((await status()).active,confirmed.active);
    await request('rollback-waits','A');
    await synchronized('pending rollback');
    await rollback();
    await until(()=>!store.read(true).native.pending && !service.busy,'discard rollback');
    assert.equal((await status()).active,confirmed.active);
    await request('rollback-cancelled','A');
    await synchronized('discard rollback');
    report.restartRollback = true;
    await checkDiagnostics('native');
    await click('powerButton');
    await until(()=>js("!running && !$('powerButton').disabled"),'final stop');
    if (archive && !vmTun) {
      assert.ok(await js("$('homePublicIp').textContent==='—' && $('homeLatency').textContent==='Не проверено'"));
      report.diagnosticsCleared = true;
    }
    const previous=store.read(true);
    if (proxyMode) {
      assert.equal(proxy.writes,2);assert.equal(proxy.restores,2);assert.equal(proxy.enabled,null);
      report.nativeProxyCycles={writes:proxy.writes,restores:proxy.restores};
    }
    await select('sing-box');
    await until(()=>js("backend==='sing-box' && !checkingCore"),'return to sing-box');
    assert.deepEqual(store.read(true),previous);
    report.returned=await service.versionInfo();
    if (!vmTun) {
      assert.equal(previous.profile.routing.trafficMode,proxyMode?'system-proxy':'local-proxy');
      assert.equal(service.legacy.proxy,proxy);
      await click('powerButton');
      await until(()=>js("running && !$('powerButton').disabled"),'legacy launch');
      assert.ok(service.legacy.isRunning() && !service.native.isRunning());
      if (proxyMode) assert.equal(proxy.enabled,port);
      const observed=seen.length;
      await checkDiagnostics('sing-box');
      await request('legacy-after-return','A');
      assert.deepEqual(seen.slice(observed),[{label:'A',resource:'/legacy-after-return'}]);
      await click('powerButton');
      await until(()=>!service.isRunning() && js("!running && !$('powerButton').disabled"),'legacy stop');
      assert.deepEqual(store.load(),previous.profile);
      report.legacyTraffic = true;
    }
    if (proxyMode) {
      assert.equal(proxy.writes,3);assert.equal(proxy.restores,3);assert.equal(proxy.enabled,null);
      report.totalProxyCycles={writes:proxy.writes,restores:proxy.restores};
      report.proxy='mock settings, live Windows HTTP';
    }
    assert.equal(seen.filter(e=>e.resource==='/large').length,2);
    assert.deepEqual(seen.filter(e=>e.resource==='/large').map(e=>e.label),['A','B']);
    // The client's ten built-in connectivity tests intentionally reuse
    // /check. Verify their exits independently, including after recovery.
    report.connectivity = seen.filter(e=>e.resource==='/check').map(e=>e.label);
    assert.deepEqual(report.connectivity,Array.from('ABABABABBA'));
    const unique = seen.filter(e=>e.resource!=='/check' && e.resource!=='/large');
    assert.equal(new Set(unique.map(e=>e.resource)).size,unique.length);
    report.resumeMethod='handler-only';
    for (const file of fs.readdirSync(service.native.userDataPath).filter(n=>n.endsWith('.state')||n==='profile.json')) {
      assert.ok(!fs.readFileSync(path.join(service.native.userDataPath,file)).includes('dummy-only'));
    }
    report.result='PASS';
    const reportPath=vmTun ? process.env.OBHOD_NATIVE_VM_REPORT : path.join(process.env.OBHOD_NATIVE_UI_DIR || path.join(path.dirname(binary),'..'),proxyMode?'windows-proxy-ui.json':'windows-ui.json');
    fs.writeFileSync(reportPath,JSON.stringify(report,null,2));
    console.log('NATIVE_UI_PASS',JSON.stringify({seen,sha256:report.download.sha256}));
  } catch (error) {
    console.error('UI',JSON.stringify(await debug()),service.status().error,JSON.stringify(seen));
    throw error;
  } finally { clearTimeout(subscriptions.timer); }
}
function close() { release?.();servers.forEach(server=>server.close()); }
module.exports={ binary,proxyBinary,setup,run,close,proxy,fetch:async()=>new Response(feed) };
