// Run: npx electron scripts/capture-doc-screenshots.js
// Renders the real interfaces with reserved example addresses and synthetic state.
// No production main process, network core, real router or user data is used.
const { app, BrowserWindow, ipcMain, session } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { DEFAULT_CONFIG, PODKOP_PRESETS, parseProxyUri } = require('../shared/profile');
const { defaultRouterProfile } = require('../openwrt/lib/config');
const { buildCore } = require('./build-openwrt-core');
const root = path.resolve(__dirname, '..');
const output = path.join(root, 'docs/images');
const toolsDir = process.env.OBHOD_DOC_LUCI_TOOLS || path.join(root, '.tmp/openwrt-tools');
const openwrtSource = process.env.OBHOD_DOC_OPENWRT_SOURCE;
app.disableHardwareAcceleration();
app.setPath('userData', path.join(root, '.tmp', 'docs-preview-' + process.pid));
const exampleTunnels = () => [
  parseProxyUri('socks5://192.0.2.10:1080#' + encodeURIComponent('Основное подключение')),
  parseProxyUri('vless://11111111-1111-4111-8111-111111111111@198.51.100.20:443?security=tls&sni=example.org#' + encodeURIComponent('Сервер подписки · Европа')),
  parseProxyUri('vless://22222222-2222-4222-8222-222222222222@203.0.113.30:443?security=tls&sni=example.net#' + encodeURIComponent('Сервер подписки · Азия'))
];
function profile(router = false) {
  const value = router ? defaultRouterProfile() : structuredClone(DEFAULT_CONFIG);
  value.tunnels = exampleTunnels();
  Object.assign(value.routing, {
    activeTunnelId: value.tunnels[0].id, failoverEnabled: true,
    failoverTunnelIds: value.tunnels.slice(0, 2).map(t => t.id), failoverInterval: '1m',
    presetIds: ['telegram', 'discord'], onboardingCompleted: true, dnsResolverEnabled: true,
    dnsProtocol: 'https', dnsServer: 'cloudflare-dns.com', dnsBootstrap: '1.1.1.1',
    localLists: [{ id: 'docs-example', name: 'Рабочие сайты', enabled: true,
      domains: ['example.com', 'docs.example.org', 'media.example.net'], cidrs: [] }],
    remoteLists: [], applicationRules: [], autoCheckUpdates: false
  });
  return value;
}
const paint = async win => {
  await win.webContents.executeJavaScript('document.fonts.ready');
  await win.webContents.executeJavaScript('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))');
  await new Promise(r => setTimeout(r, 350));
};
async function shot(win, name, code) {
  if (code) await win.webContents.executeJavaScript(code);
  await win.webContents.executeJavaScript('if (document.activeElement instanceof HTMLElement) document.activeElement.blur();');
  await paint(win);
  await win.webContents.capturePage();
  await paint(win);
  fs.writeFileSync(path.join(output, name + '.png'), (await win.webContents.capturePage()).toPNG());
  console.log('Captured ' + name);
}
async function windows() {
  const demo = profile();
  demo.subscriptionRevision = 'docs';
  demo.subscriptionIds = demo.tunnels.slice(1).map(tunnel => tunnel.id);
  const stamp = Date.now();
  const subscription = { host: 'subscription.example.com', interval: 6, count: demo.subscriptionIds.length,
    checkedAt: stamp - 22 * 60000, nextAt: stamp + 338 * 60000, revision: demo.subscriptionRevision };
  const status = { running: true, startedAt: Date.now() - 12 * 60000,
    engineVersion: '1.14.0-rc.1-awgm.15',
    ruleStatus: { sourcesReady: 3, sourcesTotal: 3, knownEntries: 3, entriesComplete: false, warnings: [] } };
  ipcMain.handle('docs:fixture', (_, method) => {
    switch (method) {
      case 'loadProfile': return demo;
      case 'status': return status;
      case 'connectionInfo': return { name: demo.tunnels[0].name, type: 'socks5', latency: 84, available: true };
      case 'publicIp': return '203.0.113.50';
      case 'presets': return PODKOP_PRESETS;
      case 'appVersion': return require('../package.json').version;
      case 'updateStatus': return { type: 'idle', message: 'Обновления ещё не проверялись.', version: '' };
      case 'subscriptionStatus': return { subscription, busy: false, pending: false };
      case 'engineVersion': return status.engineVersion;
      case 'installedApplications': case 'runningApplications': return [];
      default: throw new Error('Documentation fixture does not support ' + method);
    }
  });
  const win = new BrowserWindow({ show: false, width: 1162, height: 710, useContentSize: true,
    ...(process.platform === 'win32' ? { titleBarStyle: 'hidden', titleBarOverlay: { color: '#10131f', symbolColor: '#e6e8fa', height: 64 } } : {}),
    webPreferences: { preload: path.join(__dirname, 'docs-preview-preload.js'), contextIsolation: true, sandbox: true, backgroundThrottling: false } });
  await win.loadFile(path.join(root, 'windows/src/renderer/index.html'));
  await win.webContents.insertCSS('*,*::before,*::after{animation:none!important;transition:none!important}');
  for (let i = 0; i < 100; i++) {
    if (await win.webContents.executeJavaScript('typeof config !== "undefined" && !!config && document.querySelectorAll("#tunnelCards .tunnel-card").length === 3')) break;
    await new Promise(r => setTimeout(r, 50));
  }
  if (!await win.webContents.executeJavaScript('typeof config !== "undefined" && !!config && document.querySelectorAll("#tunnelCards .tunnel-card").length === 3')) {
    throw new Error('Windows documentation fixture did not finish loading');
  }
  await win.webContents.executeJavaScript('updateLatency(); updatePublicIp();');
  await shot(win, 'windows-home', "showView('home');");
  win.setContentSize(1162, 810);
  await shot(win, 'windows-connections', "showView('settings'); showSettingsPane('tunnels');");
  await shot(win, 'windows-subscription', "config.tunnels = config.tunnels.slice(0,1); config.routing.failoverEnabled = false; renderAll(); renderSubscription({ subscription: null }); document.getElementById('importProxy').click(); document.getElementById('proxyUri').value='https://subscription.example.com/example'; renderProxyImportType();");
  await shot(win, 'windows-import', "document.getElementById('proxyImportType').value='subscription'; renderProxyImportType();");
  await win.webContents.executeJavaScript("document.getElementById('proxyDialog').close(); Promise.all([window.obhod.loadProfile(),window.obhod.subscriptionStatus()]).then(([saved,status])=>{config=saved;renderAll();renderSubscription(status);});");
  await shot(win, 'windows-rules', "showView('settings'); showSettingsPane('routing');");
  await shot(win, 'windows-domain-list', "showRuleList('site-lists'); document.getElementById('addLocalList').click(); document.getElementById('localListName').value='Рабочие сайты'; document.getElementById('localDomains').value='example.com\\ndocs.example.org\\nmedia.example.net';");
  await win.webContents.executeJavaScript("document.getElementById('localDialog').close();");
  await shot(win, 'windows-failover', "showSettingsPane('failover'); document.querySelector('#settings-failover details').open=true;");
  win.setContentSize(1162, 980);
  await shot(win, 'windows-network', "showSettingsPane('network');");

  await shot(win, 'windows-dns', "showSettingsPane('dns'); document.querySelector('#settings-dns details').open=true;");
  win.setContentSize(1162, 760);
  await shot(win, 'windows-backup', "showSettingsPane('backup');");
  win.setContentSize(1162, 710);
  await shot(win, 'windows-core', "setRunning(false); showSettingsPane('core');");
  await shot(win, 'windows-start', "config.tunnels=[]; config.subscriptionIds=[]; config.routing.failoverEnabled=false; config.routing.activeTunnelId=null; renderAll(); showFirstServer(); showView('home');");
  win.hide();
}
async function openwrt() {
  const version = openwrtSource ? '0.1.20-r13' : '0.1.20';
  const luciPath = openwrtSource
    ? path.join(openwrtSource, 'luci-app-obhod/www/luci-static/resources')
    : path.join(root, 'openwrt/luci-app-obhod/htdocs/luci-static/resources');
  const routerCore = openwrtSource ? fs.readFileSync(path.join(luciPath, 'obhod/core.js'), 'utf8') : buildCore();
  const saved = { version: 1, profile: profile(true), options: { interfaces: ['br-lan'], manageDns: true, ipv6: false,
    dnsPoolMode: 'balanced', dnsUpstreams: ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'], dnsBootstrapServers: ['1.1.1.1', '1.0.0.1'] } };
  saved.subscription = { url: 'https://subscription.example.com/demo', tunnelIds: saved.profile.tunnels.slice(1).map(t => t.id),
    autoUpdate: true, intervalHours: 6 };
  saved.subscriptionRevision = 'docs';
  const css = fs.readFileSync(path.join(luciPath, 'obhod/overview.css'), 'utf8');
  const loader = fs.readFileSync(path.join(toolsDir, 'luci-25.12.6.js'), 'utf8');
  const theme = fs.readFileSync(path.join(toolsDir, 'luci-bootstrap-25.12.6.css'), 'utf8');
  const source = fs.readFileSync(path.join(luciPath, 'view/obhod/overview.js'), 'utf8');
  const backend = openwrtSource ? path.join(openwrtSource, 'obhod') : path.join(root, 'openwrt/obhod/files');
  const catalog = JSON.parse(fs.readFileSync(path.join(backend, 'usr/share/obhod/core-catalog.json')));
  const versions = catalog.packages.filter(v => v.arch === 'aarch64_cortex-a53' && v.manager === 'apk').map(v => ({
    profile: v.profile, value: v.coreVersion, recommended: v.coreVersion === '1.13.21-obhod.5', downloadBytes: v.bytes, installedBytes: v.installedBytes
  }));
  const win = new BrowserWindow({ show: false, width: 1180, height: 1140, useContentSize: true,
    webPreferences: { contextIsolation: true, sandbox: true, backgroundThrottling: false } });
  await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent('<!doctype html><html data-darkmode="true"><meta charset="utf-8"><style>' + theme + '</style><style>body{font:14px sans-serif;margin:28px;padding:0;min-height:0}#page{width:100%;max-width:1120px;margin:auto}*,*::before,*::after{animation:none!important;transition:none!important}</style><main id="page"></main></html>'));
  await win.webContents.executeJavaScript(`(async()=>{
    new Function(${JSON.stringify(loader)})(); window.L=window.LuCI.prototype;
    String.prototype.format=function(...args){let i=0;return this.replace(/%[sd]/g,()=>String(args[i++]));};
    L.env.base_url='/luci-static/resources';L.error=L.raise;
    L.Request.get=async url=>({ok:true,url,text:()=>${JSON.stringify(routerCore)}});
    const core=await L.require('obhod.core'),dom=await L.require('dom');
    const saved=${JSON.stringify(saved)},versions=${JSON.stringify(versions)};
    const stamp=Math.floor(Date.now()/1000);
    const state={running:true,enabled:true,configured:true,version:'sing-box version ${openwrtSource ? '1.15.0-alpha.13-obhod.3' : '1.13.21-obhod.5'}',coreFlavor:'sing-box',
      obhodVersion:'${version}',dnsPoolNative:true,dnsPoolReady:true,routeName:'Основное подключение',routeDelay:'84',routeOk:true,routeCheckedAt:stamp,
      subscriptionRevision:'docs',subscriptionChecked:stamp-1320,subscriptionNext:stamp+20280,subscriptionState:'done',
      subscriptionMessage:'Список подключений подписки обновлён.'};
    const checks=['Конфигурация','Служба','LAN-интерфейсы','Перехват трафика','DNS роутера','HTTPS через подключение','FakeIP через DNS роутера'].map(name=>({name,ok:true,message:name==='HTTPS через подключение'?'Основное подключение · 84 мс':'Проверка выполнена.'}));
    const rpc={declare:spec=>async()=>{
      if(spec.method==='status')return state;
      if(spec.method==='interfaces')return{devices:[{name:'br-lan',label:'lan · br-lan · 192.0.2.1',up:true},{name:'br-guest',label:'guest · br-guest',up:true}]};
      if(spec.method==='coreVersions')return{versions};
      if(spec.method==='coreSizes')return Object.fromEntries(versions.filter(v=>v.recommended).map(v=>[v.profile,v]));
      if(spec.method==='diagnostics')return{checks,note:'Шлюз и DNS клиентского устройства должны указывать на этот роутер.'};
      if(spec.method==='logs')return{text:'Пример журнала. Личные данные и реальные запросы не используются.'};
      throw new Error('Unsupported documentation RPC '+spec.method);
    }};
    const view={extend:v=>v},fs={read:async file=>file.endsWith('settings.json')?JSON.stringify(saved):''};
    const ui={createHandlerFn:(owner,fn)=>(...args)=>fn.apply(owner,args),addNotification:()=>{},showModal:()=>{},hideModal:()=>{}};
    const pageL={resource: name => name === 'obhod/obhod-icon.svg'
        ? 'data:image/svg+xml;base64,${fs.readFileSync(path.join(root, 'openwrt/luci-app-obhod/htdocs/luci-static/resources/obhod/obhod-icon.svg')).toString('base64')}'
        : 'data:text/css;base64,${Buffer.from(css).toString('base64')}'};
    const uci={load:async()=>{},get:()=> 'UTC'};
    const page=new Function('view','rpc','fs','ui','uci','poll','core','E','L',${JSON.stringify(source)})(view,rpc,fs,ui,uci,{add:()=>{}},core,(...args)=>dom.create(...args),pageL);
    document.getElementById('page').appendChild(page.render(await page.load()));window.obhodPage=page;
    await new Promise(r=>{const l=page.root.querySelector('link');if(l.sheet)r();else l.onload=r;});
  })()`);
  for (const tab of ['overview', 'connections', 'rules', 'protocols', 'network', 'diagnostics']) {
    await shot(win, 'openwrt-' + tab, `obhodPage.selectTab('${tab}'); scrollTo(0,0);`);
  }
  await shot(win, 'openwrt-import', "obhodPage.selectTab('connections'); obhodPage.importDetails.open=true; obhodPage.importMode.value='subscription'; obhodPage.importText.value='https://subscription.example.com/example'; scrollTo(0,0);");
  await shot(win, 'openwrt-dns', "obhodPage.selectTab('network'); obhodPage.dnsPoolMode.scrollIntoView({block:'start'}); scrollBy(0,-80);");
  win.hide();
}
app.whenReady().then(async () => {
  const timer = setTimeout(() => { console.error('Screenshot capture timed out'); app.exit(1); }, 90000);
  try {
    fs.mkdirSync(output, { recursive: true });
    session.defaultSession.webRequest.onBeforeRequest({ urls: ['http://*/*', 'https://*/*'] }, (_, callback) => callback({ cancel: true }));
    await windows(); if (!process.argv.includes('--windows-only')) await openwrt(); clearTimeout(timer); app.exit(0);
  } catch (error) { console.error(error); clearTimeout(timer); app.exit(1); }
});
