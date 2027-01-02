// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { SystemProxy } = require('../windows/src/main/system-proxy');
const { ProfileStore } = require('../windows/src/main/profile-store');
const { NativeService, strictProfile } = require('../windows/src/main/native-service');
const { BackendService } = require('../windows/src/main/backend-service');
const { SubscriptionService } = require('../windows/src/main/subscription-service');
const { validateConfig, parseProxyUri } = require('../shared/profile');
const { RuleSetService } = require('../windows/src/main/rule-set-service');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'native-client-'));
  t.after(() => fs.rmSync(dir, { recursive:true, force:true }));
  const secret = { isEncryptionAvailable: () => true, encryptString: s => Buffer.from(s), decryptString: b => b.toString() };
  const store = new ProfileStore(dir, secret);
  const a = parseProxyUri('http://127.0.0.1:11000#Primary');
  const b = parseProxyUri('http://127.0.0.1:11001#Backup');
  const profile = validateConfig({ tunnels:[a,b], routing:{trafficMode:'local-proxy',presetIds:[],localLists:[],activeTunnelId:a.id} });
  const subscription = { url:'https://example.invalid/private-token',interval:0,ids:[a.id,b.id],revision:'one' };
  store.save(profile,subscription);
  return { dir, store, profile, subscription, options:{ store,userDataPath:dir,resourcesPath:dir,appPath:dir,onEvent(){} } };
}
test('Native schedules list refresh only for live, confirmed remote sources', t => {
  const { profile, options } = fixture(t);
  const native = new NativeService(options);
  t.after(() => clearInterval(native.refreshTimer));
  native.process = { exitCode: null };
  native.ready = true;
  native.runningProfile = profile;
  profile.routing.remoteLists = [{ enabled: false }];
  native.syncRefreshTimer();
  assert.equal(native.refreshTimer, null);
  profile.routing.remoteLists[0].enabled = true;
  native.syncRefreshTimer();
  const first = native.refreshTimer;
  assert.equal(first.hasRef(), false);
  native.syncRefreshTimer();
  assert.equal(native.refreshTimer, first);
  native.last = { pending: 'pending' };
  native.syncRefreshTimer();
  assert.equal(native.refreshTimer, null);
  native.last = {};
  profile.routing.remoteLists = [];
  profile.routing.presetIds = ['test'];
  native.syncRefreshTimer();
  assert.ok(native.refreshTimer && native.refreshTimer !== first);
  native.process = null;
  native.syncRefreshTimer();
  assert.equal(native.refreshTimer, null);
});

test('A clean Windows profile starts with Native full and keeps it after the first save', async t => {
  const { options, store, profile } = fixture(t);
  fs.unlinkSync(store.filePath);
  const service = new BackendService(options);
  assert.equal(service.backend, 'native');
  assert.equal(service.selection().nativeFlavor, 'full');
  assert.equal(service.selection().nativeFull, false);
  assert.throws(() => service.native.client.binary(), /отсутствует/);
  assert.equal(fs.existsSync(store.filePath), false);
  assert.deepEqual(JSON.parse(fs.readFileSync(service.file, 'utf8')), { backend:'native', flavor:'full' });
  store.save(profile);
  assert.equal(new BackendService(options).backend,'native');
  service.legacy.selectCore = async () => {};
  await service.choose('sing-box');
  assert.equal(new BackendService(options).backend,'sing-box');
  fs.unlinkSync(store.filePath);
  assert.equal(new BackendService(options).backend,'sing-box');
});

test('Windows never guesses a new backend for an old profile or unreadable selection', t => {
  const { options, store } = fixture(t);
  const original = fs.readFileSync(store.filePath);
  const prior = new BackendService(options);
  assert.equal(prior.backend, 'sing-box');
  assert.deepEqual(fs.readFileSync(store.filePath), original);
  assert.equal(fs.existsSync(prior.file),false);
  fs.writeFileSync(store.filePath, '{');
  assert.equal(new BackendService(options).backend, 'sing-box');
  assert.equal(fs.readFileSync(store.filePath,'utf8'), '{');
  fs.unlinkSync(store.filePath);
  fs.writeFileSync(prior.file, '{');
  assert.equal(new BackendService(options).backend, 'unknown');
  assert.equal(fs.readFileSync(prior.file,'utf8'), '{');
  fs.unlinkSync(prior.file);
  fs.mkdirSync(prior.file + '.tmp');
  assert.equal(new BackendService(options).backend, 'unknown');
  assert.equal(fs.existsSync(prior.file), false);
});

test('Native validates selection before legacy defaults can replace a missing node', t => {
  const { profile,options } = fixture(t);
  const service = new BackendService(options);
  assert.equal(service.backend,'sing-box');
  assert.throws(()=>strictProfile({ ...profile,tunnels:profile.tunnels.slice(1) }),/отсутствует/);
  fs.writeFileSync(service.file,'{');
  const broken = new BackendService(options);
  assert.equal(broken.backend,'unknown');
  assert.throws(()=>broken.current,/Повреждён/);
});
test('Windows persists a verified Native build separately and reads the original Native choice as full', async t => {
  const { dir, store, options } = fixture(t);
  const before = fs.readFileSync(store.filePath);
  const runtime = path.join(dir, 'runtime');
  fs.mkdirSync(runtime);
  for (const file of ['obhod-core.exe', 'obhod-core-proxy.exe']) fs.writeFileSync(path.join(runtime, file), '');
  const service = new BackendService(options);
  assert.deepEqual(service.selection(), {backend:'sing-box', nativeFlavor:'full', nativeFull:true, nativeProxy:true});
  service.native.client.capabilities = async flavor => {
    assert.equal(flavor, 'proxy');
    return {version:'test', outbounds:['http']};
  };
  const selected = await service.choose('native', 'proxy');
  assert.equal(selected.nativeFlavor, 'proxy');
  assert.equal(selected.engineVersion, 'Obhod Native test');
  const reopened = new BackendService(options);
  assert.equal(reopened.status().backend, 'native');
  assert.equal(reopened.native.client.binary(), path.join(runtime,'obhod-core-proxy.exe'));
  fs.unlinkSync(path.join(runtime,'obhod-core-proxy.exe'));
  assert.equal(reopened.status().nativeProxy, false);
  assert.throws(() => reopened.native.client.binary(), /отсутствует/);
  assert.equal(reopened.status().backend, 'native');
  fs.writeFileSync(service.file, JSON.stringify({backend:'native'}));
  assert.equal(new BackendService(options).native.client.binary(), path.join(runtime,'obhod-core.exe'));
  fs.writeFileSync(service.file, JSON.stringify({backend:'native', flavor:'../other.exe'}));
  assert.equal(new BackendService(options).backend, 'unknown');
  assert.deepEqual(fs.readFileSync(store.filePath), before);
});

test('Windows keeps the current choice on unavailable, busy, unsupported and failed build changes', async t => {
  const { store, options, profile, subscription } = fixture(t);
  const service = new BackendService(options);
  await assert.rejects(service.choose('native','proxy'), /отсутствует/);
  await assert.rejects(service.choose('native','custom.exe'), /Неизвестная/);
  assert.equal(fs.existsSync(service.file),false);
  service.native.client.capabilities = async flavor => ({
    version:'test', outbounds:flavor === 'full' ? ['http','wireguard','awg'] : ['http']
  });
  const wg = {id:'wg', type:'wireguard', addresses:['192.0.2.1/32'], privateKey:'synthetic',
    endpointHost:'wireguard.invalid', peerPublicKey:'synthetic'};
  const group = validateConfig({tunnels:[...profile.tunnels,wg], routing:{...profile.routing,
    failoverEnabled:true, failoverTunnelIds:[profile.tunnels[0].id,'wg']}});
  store.save(group,subscription);
  await service.choose('native');
  const choice = fs.readFileSync(service.file);
  await assert.rejects(service.choose('native','proxy'), /WireGuard/);
  store.save(profile,subscription,{confirmed:service.native.pack({profile:group,subscription})});
  await assert.rejects(service.choose('native','proxy'), /WireGuard/);
  store.save(profile,subscription);
  service.native.process = {exitCode:null};
  await assert.rejects(service.choose('native','proxy'), /отключите/);
  service.native.process = null;
  let release;
  service.native.client.capabilities = () => new Promise((_, reject) => { release = reject; });
  const choosing = service.choose('native', 'proxy');
  await assert.rejects(service.choose('sing-box'), /отключите/);
  await assert.rejects(service.start(profile), /смены ядра/);
  release(new Error('Нет ответа ядра'));
  await assert.rejects(choosing,/ответа/);
  assert.equal(service.busy,false);
  assert.equal(service.status().nativeFlavor,'full');
  assert.deepEqual(fs.readFileSync(service.file),choice);
});

test('Native restores the whole local list batch if the second replacement fails', async t => {
  const {dir,profile}=fixture(t);
  let version=1;
  const calls=[];
  const service=new RuleSetService(dir,()=>{},async url=>{
    calls.push(url);
    return new Response(JSON.stringify({version:3,rules:[{domain:['v'+version+'.test']}]}));
  });
  const options={native:true,verify:async files=>assert.equal(files.length,2)};
  profile.routing.remoteLists=['one','two'].map(id=>({id,kind:'domains',enabled:true,url:'https://example.invalid/'+id+'.json'}));
  const first=await service.prepare(profile,options);
  const paths=first.preparedRuleSets.map(r=>r.path);
  const old=paths.map(file=>fs.readFileSync(file,'utf8'));
  for (const file of paths) fs.utimesSync(file,1,1);
  version=2;
  const rename=fs.renameSync;
  const mocked=t.mock.method(fs,'renameSync',(src,dst)=>{
    if (dst===paths[1]) throw Object.assign(new Error('second replacement denied'),{code:'EPERM'});
    return rename(src,dst);
  });
  await assert.rejects(service.prepare(profile,options));
  mocked.mock.restore();
  assert.deepEqual(paths.map(file=>fs.readFileSync(file,'utf8')),old);
  assert.ok(service.nativeDue(profile));
  calls.length=0;
  version=3;
  const final=await service.prepare(profile,options);
  assert.deepEqual(final.preparedRuleSets.map(r=>r.path),paths);
  assert.equal(calls.length,2);
  for (const file of paths) assert.match(fs.readFileSync(file,'utf8'),/v3\.test/);
  assert.deepEqual(fs.readdirSync(service.directory).sort(),paths.map(x=>path.basename(x)).sort());
});
test('Native recovers interrupted list replacements before reusing any cached file', async t => {
  const {dir}=fixture(t);
  const lists=['one','two','three'].map(id=>({id,kind:'domains',enabled:true,url:'https://example.invalid/'+id+'.json'}));
  const config=remoteLists=>({routing:{presetIds:[],localLists:[],remoteLists}});
  const options={native:true,verify:async()=>{}};
  const crash = async () => {
    const [moduleFile,root,stage]=process.argv.slice(1);
    const {RuleSetService}=require(moduleFile);
    const fs=require('node:fs'), path=require('node:path');
    const svc=new RuleSetService(root,()=>{},async()=>new Response('{"version":3,"rules":[{"domain":["draft.test"]}]}'));
    const rename=fs.renameSync;
    let count=0;
    fs.renameSync=(from,to)=>{
      if (stage==='prepared' && path.basename(to)==='.native-replacing') process.exit(72);
      const publishing=path.dirname(to)===svc.directory && to.endsWith('.json');
      if (publishing && stage==='rollback' && count===2) {
        count++;
        throw new Error('simulated write error');
      }
      rename(from,to);
      if (stage==='committed' && path.basename(from)==='.native-replacing') process.exit(72);
      if (publishing && (++count===Number(stage) || (stage==='rollback' && count===4))) process.exit(72);
    };
    await svc.prepare(JSON.parse(require('node:fs').readFileSync(0,'utf8')),{native:true,verify:async()=>{}});
  };
  for (const stage of ['prepared','1','2','3','rollback','committed']) {
    const root=path.join(dir,stage);
    const service=new RuleSetService(root,()=>{},async()=>new Response('{"version":3,"rules":[{"domain":["old.test"]}]}'));
    const original=await service.prepare(config([lists[0],lists[2]]),options);
    for (const f of original.preparedRuleSets) fs.utimesSync(f.path,1,1);
    const result=spawnSync(process.execPath,['-e','('+crash.toString()+')()',require.resolve('../windows/src/main/rule-set-service'),root,stage],
                           {input:JSON.stringify(config(lists)),encoding:'utf8',windowsHide:true,timeout:15000});
    assert.equal(result.status,72,result.stderr||String(result.error));
    const restored=new RuleSetService(root,()=>{},async()=>{throw new Error('offline');});
    if (stage==='committed') {
      assert.equal(restored.nativeDue(config(lists)),false);
      const fresh=await restored.prepare(config(lists),options);
      assert.equal(fresh.preparedRuleSets.length,3);
      assert.equal(fs.readdirSync(restored.directory).length,3);
      for (const file of fresh.preparedRuleSets) assert.match(fs.readFileSync(file.path,'utf8'),/draft\.test/);
      continue;
    }
    assert.ok(restored.nativeDue(config(lists)));
    await assert.rejects(restored.prepare(config(lists),options));
    const expected=original.preparedRuleSets.map(entry=>path.basename(entry.path)).sort();
    assert.deepEqual(fs.readdirSync(restored.directory).sort(),expected);
    for (const file of original.preparedRuleSets) {
      assert.match(fs.readFileSync(file.path,'utf8'),/old\.test/);
      assert.ok(fs.statSync(file.path).mtimeMs<2000);
    }
  }
});
test('Native rejects profile coercion and silently removed rules',t=>{
  const {profile}=fixture(t);
  for (const [path,mutate] of [
    ['trafficMode',p=>{p.routing.trafficMode='unknown';}],
    ['dnsTtl',p=>{p.routing.dnsTtl='60';}],
    ['presetIds',p=>{p.routing.presetIds=['missing'];}],
    ['domain',p=>{p.routing.localLists=[{id:'a',name:'test',domains:[14],cidrs:[]}];}],
    ['transportType',p=>{p.tunnels[0].transportType='unsupported';}],
    ['obfsType',p=>{p.tunnels[0].obfsType='unsupported';}],
    ['id',p=>{p.tunnels[1].id=p.tunnels[0].id;}],
    ['applicationRules',p=>{p.routing.applicationRules=[{id:'a',path:'C:\\App.exe',enabled:true,action:'proxy'},
      {id:'b',path:'C:\\app.exe',enabled:true,action:'direct'}];}],
    ['unknownField',p=>{p.routing.unknownField='unknown-test-value';}]
  ]) {
    const candidate=structuredClone(profile);
    mutate(candidate);
    assert.throws(()=>strictProfile(candidate),error=>!error.message.includes('unknown-test-value') &&
      (error.message.includes(path) || path==='domain' && error.message.includes('домен')),path);
  }
  assert.deepEqual(strictProfile(profile),profile);
});
test('Native retires only the replaced session after an offline save', t=>{
  const {dir,store,profile,subscription} = fixture(t);
  const session = 'ccf8a400-07e4-4540-96ba-c46bf587b06c';
  const state = path.join(dir,'native-'+session+'.state');
  const foreign = path.join(dir,'native-ccf8a400-07e4-4540-96ba-c46bf587b06d.state');
  for (const file of [state,foreign]) fs.writeFileSync(file,'test');
  store.save(profile,subscription,{session,active:'active'});
  store.save(profile,subscription,{session,active:'active',edit:'edit'});
  assert.ok(fs.existsSync(state));
  fs.mkdirSync(store.filePath+'.tmp');
  assert.throws(()=>store.save(profile,subscription,{edit:'next'}));
  assert.ok(fs.existsSync(state));
  fs.rmdirSync(store.filePath+'.tmp');
  store.save(profile,subscription,{edit:'next'});
  assert.ok(!fs.existsSync(state));
  assert.ok(fs.existsSync(foreign));
});
test('Native recovery resolves crashes on both sides of the core commit',async t=>{
  const {store,options,profile,subscription}=fixture(t);
  const marker = { active:'r0' };
  const client = { state:async()=>marker };
  const native = new NativeService({...options,client});
  const record = { profile:structuredClone(profile),subscription };
  record.profile.routing.activeTunnelId=profile.tunnels[1].id;
  const stage = () => fs.writeFileSync(native.intent,JSON.stringify({before:{active:'r0'},stored:store.encode(record.profile,subscription,{session:'test',active:'r1'})}));
  stage();await native.recover();
  assert.deepEqual(store.load(),profile);
  marker.active='foreign';stage();await assert.rejects(native.recover(),/расходится/);
  assert.ok(fs.existsSync(native.intent));
  marker.active='r1';await native.recover();
  assert.deepEqual(store.load(),record.profile);
  assert.ok(!fs.existsSync(native.intent));
  const out=fs.readFileSync(store.filePath,'utf8');
  assert.ok(!out.includes('private-token')&&!out.includes('127.0.0.1'));
});
test('Native rejects a stale refresh and a removed active ID without replacing either',async t=>{
  const {store,profile}=fixture(t);
  const backend={revision:1,isNative:true,apply:async()=>assert.fail('stale or removed selection was applied')};
  let unblock;
  const s=new SubscriptionService({store,backend,running:()=>null,canSave:()=>true,onChange(){},
    fetchImpl:async()=>new Promise(resolve=>{unblock=resolve})});
  const load=s.refresh();
  backend.revision++;
  unblock(new Response('http://127.0.0.1:12000#Primary'));
  await assert.rejects(load,/изменились/);
  const remove=s.refresh();unblock(new Response('http://127.0.0.1:11001#Backup'));
  await assert.rejects(remove,/исчез выбранный/);
  assert.deepEqual(store.load(),profile);
  assert.equal(s.status().subscription.failed,true);
});
test('System proxy transaction restores only owned values, even during a failed enable',async t=>{
  const {dir}=fixture(t);
  const initial = { ProxyEnable:'0x0', ProxyServer:'before:9090',ProxyOverride:null };
  const state = {...initial};
  let fail=false;
  const proxy = new SystemProxy(dir,'win32',{
    query:async name=>state[name], add:async(name,type,value)=>{if(fail && name==='ProxyEnable')throw new Error('registry unavailable');state[name]=value;},
    remove:async name=>{ state[name]=null; }
  });
  await proxy.enable(20100);
  assert.equal(state.ProxyServer,'127.0.0.1:20100');
  await proxy.restore();assert.deepEqual(state,initial);
  fail=true;await assert.rejects(proxy.enable(20100),/registry unavailable/);
  assert.deepEqual(state,initial);fail=false;
  await proxy.enable(20100);
  state.ProxyOverride='new-user-exception';await proxy.restore();
  assert.deepEqual(state,{...initial,ProxyOverride:'new-user-exception'});
  await proxy.enable(20100);
  state.ProxyServer='external:8888';
  const external={...state};
  await proxy.restore();assert.deepEqual(state,external);
});

test('Native leaves the last readable profile and intent intact on incomplete recovery', async t => {
  for (const fault of ['missing-tunnels','missing-routing','unreadable-routing','unreadable-subscription',
    'unreadable-previous','unreadable-confirmed','missing-confirmed','malformed-journal']) {
    await t.test(fault, async t => {
      const {store, options, profile, subscription} = fixture(t);
      const before = {active:'r0', session:'test'};
      store.save(profile, subscription, before);
      const original = fs.readFileSync(store.filePath);
      const pending = fault.endsWith('-confirmed');
      const marker = pending ? {active:'r0',pending:'r1'} : {active:'r1'};
      const native = new NativeService({...options, client:{state:async()=>marker}});
      const next = structuredClone(profile);
      next.routing.activeTunnelId = profile.tunnels[1].id;
      const stored = store.encode(next, subscription, {
        ...marker,session:'test',previous:store.protect({profile,subscription}),
        ...(pending ? {confirmed:store.protect({profile,subscription})} : {})
      });
      const valid = JSON.stringify({before,stored});
      const broken = Buffer.from('{').toString('base64');
      switch (fault) {
        case 'missing-tunnels': delete stored.tunnelsProtected; break;
        case 'missing-routing': delete stored.routingProtected; stored.routing = next.routing; break;
        case 'unreadable-routing': stored.routingProtected = broken; break;
        case 'unreadable-subscription': stored.subscriptionProtected = broken; break;
        case 'unreadable-previous': stored.native.previous = broken; break;
        case 'unreadable-confirmed': stored.native.confirmed = broken; break;
        case 'missing-confirmed': delete stored.native.confirmed; break;
      }
      fs.writeFileSync(native.intent, fault === 'malformed-journal' ? '{"private-token":' : JSON.stringify({before,stored}));
      const journal = fs.readFileSync(native.intent);
      let refused = false;
      try { await native.recover(); } catch (error) {
        assert.match(error.message, /журнал оставлены без изменений/);
        assert.doesNotMatch(error.message, /private-token/);
        refused = true;
      }
      const keptIntent = fs.existsSync(native.intent) && journal.equals(fs.readFileSync(native.intent));
      assert.deepEqual({refused, keptIntent, keptProfile:original.equals(fs.readFileSync(store.filePath))},
                       {refused:true, keptIntent:true, keptProfile:true});
      assert.deepEqual(store.read(true).profile, profile);
      fs.writeFileSync(native.intent, valid);
      await native.recover();
      assert.deepEqual(store.read(true).profile, next);
      assert.deepEqual(store.read(true).subscription, subscription);
      assert.deepEqual(native.activeRecord(store.read(true)).profile, pending ? profile : next);
      assert.ok(!fs.existsSync(native.intent) && native.canRollback);
    });
  }
});

test('Native refuses an incomplete protected profile instead of migrating it as a legacy setup', t => {
  const {store, profile, subscription} = fixture(t);
  const stored = store.encode(profile,subscription,{active:'r0', session:'test'});
  delete stored.tunnelsProtected;
  fs.writeFileSync(store.filePath, JSON.stringify(stored));
  const before = fs.readFileSync(store.filePath);
  assert.throws(() => store.read(true), /профиль/);
  assert.deepEqual(fs.readFileSync(store.filePath), before);
});
