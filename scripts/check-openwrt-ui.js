// Run with Electron; deliberately named check-* to avoid Node's test discovery.
const { app, BrowserWindow } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { buildCore } = require('./build-openwrt-core');
const { defaultRouterProfile } = require('../openwrt/lib/config');
const { parseProxyUri } = require('../shared/profile');
const root = path.resolve(__dirname, '..');
const loaderFlag = process.argv.indexOf('--luci-loader');
const luciRuntime = loaderFlag === -1 ? '' : fs.readFileSync(process.argv[loaderFlag + 1], 'utf8');
const css = fs.readFileSync(path.join(root, 'openwrt/luci-app-obhod/htdocs/luci-static/resources/obhod/overview.css'), 'utf8');
const themeFlag = process.argv.indexOf('--luci-theme');
const themeCSS = themeFlag === -1 ? '' : fs.readFileSync(process.argv[themeFlag + 1], 'utf8');
// Standalone fixture only; native runs use the unmodified Bootstrap stylesheet.
const fixtureTheme = themeCSS || ':root{--background-color-high:#fff;--background-color-medium:#f9f9f9;--background-color-low:#f5f5f5;--text-color-high:#404040;--border-color-medium:#ddd}:root[data-darkmode="true"]{--background-color-high:#222;--background-color-medium:#282828;--background-color-low:#2c2c2c;--text-color-high:#bfbfbf;--border-color-medium:#444}';
app.disableHardwareAcceleration();
app.setPath('userData', path.join(root, '.tmp', 'openwrt-ui-test'));

app.whenReady().then(async () => {
  const window = new BrowserWindow({ show: false, width: 1180, height: 720, webPreferences: { contextIsolation: true, sandbox: true, backgroundThrottling: false } });
  const timeout = setTimeout(() => { console.error('OpenWrt UI test timed out'); app.exit(1); }, 60000);
  try {
    await window.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent('<!doctype html><html data-darkmode="true"><style>'+fixtureTheme+'</style><style>html{background:var(--background-color-high)}body{font:14px sans-serif;margin:28px;padding:0;min-height:0;background:var(--background-color-high);color:var(--text-color-high)}#page{width:100%;max-width:1120px;margin:0 auto}</style><main id="page"></main>'));
    const profile = defaultRouterProfile();
    profile.tunnels = Array.from({ length: 50 }, (_, index) => parseProxyUri(`socks5://192.0.2.10:${1080 + index}#${encodeURIComponent('Сервер ' + index + ' с очень длинным названием '.repeat(5))}`));
    profile.routing.activeTunnelId = profile.tunnels[0].id;
    profile.routing.failoverEnabled = true;
    profile.routing.failoverTunnelIds = profile.tunnels.slice(0, 2).map((tunnel) => tunnel.id);
    const saved = { version: 1, profile, options: { interfaces: ['br-lan'], manageDns: true, ipv6: false } };
    const source = fs.readFileSync(path.join(root, 'openwrt/luci-app-obhod/htdocs/luci-static/resources/view/obhod/overview.js'), 'utf8');
    const result = await window.webContents.executeJavaScript(`(async () => {
      const assert = (value, message) => { if (!value) throw new Error(message); };
      let core, nativeLoader = false, nativeDOM = null;
      const pageL = {resource: name => name === 'obhod/obhod-icon.svg'
        ? 'data:image/svg+xml;base64,${fs.readFileSync(path.join(root, 'openwrt/luci-app-obhod/htdocs/luci-static/resources/obhod/obhod-icon.svg')).toString('base64')}'
        : 'data:text/css;base64,${Buffer.from(css).toString('base64')}'};
      const coreSource = ${JSON.stringify(buildCore())};
      const luciRuntime = ${JSON.stringify(luciRuntime)};
      if (luciRuntime) {
        // Use the unmodified loader from a verified OpenWrt rootfs. Only the
        // HTTP transport and unrelated page bootstrap are replaced for this test.
        new Function(luciRuntime)();
        window.L = window.LuCI.prototype;
        String.prototype.format = function(...args) { let i = 0; return this.replace(/%[sd]/g, () => String(args[i++])); };
        L.env.base_url = '/luci-static/resources';
        L.error = L.raise;
        L.Request.get = async (url) => ({ok:true,url,text:()=>url.includes('invalid') ? 'return {};' : coreSource});
        let rejected = false;
        try { await L.require('obhod.invalid'); } catch (error) { rejected = error instanceof TypeError && error.message.includes('factory yields invalid constructor'); }
        assert(rejected, 'Native LuCI loader reproduces the reported object-export failure');
        core = await L.require('obhod.core');
        assert(await L.require('obhod.core') === core, 'LuCI caches the module instance');
        assert(core instanceof (await L.require('baseclass')), 'Native LuCI loader accepts the core class');
        nativeDOM = await L.require('dom');
        nativeLoader = true;
      } else {
        class BaseClass {}
        BaseClass.extend = methods => { class Derived extends BaseClass {} Object.assign(Derived.prototype, methods); return Derived; };
        const Core = new Function('baseclass', coreSource)(BaseClass);
        assert(typeof Core === 'function' && Core.prototype instanceof BaseClass, 'Core exports a LuCI class constructor');
        core = new Core();
      }
      let running = false, applied = null, saves = 0, dnsPoolReady = false;
      let coreBusy = false, coreFlavor = 'sing-box-tiny', wireguard = false;
      let updateBusy = false, updateAvailable = false, updateState = '', appVersion = '0.1.5', failStatus = false, poller;
      const updateRequests = [];
      const coreRequests = [], coreVersionRequests=[];let removals=0,modalNodes=[];
      let jobBusy=false, jobState='', logBody='WARN: тестовая запись\\n';
      let refreshPending=false, rejectRefresh=false;
      const serviceRequests=[], diagnosticRequests=[];
      const notifications = [];
      function E(tag, attrs, children) {
        if (nativeDOM) return nativeDOM.create(tag, attrs, children);
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([key, value]) => {
          if (value == null) return;
          if (typeof value === 'function') node.addEventListener(key, value);
          else node.setAttribute(key, String(value));
        });
        const append = (child) => {
          if (Array.isArray(child)) child.forEach(append);
          else if (child instanceof Node) node.appendChild(child);
          else if (child != null) node.appendChild(document.createTextNode(String(child)));
        };
        append(children); return node;
      }
      const view = { extend: value => value };
      let staged=[], uploadChunks=0, handlerWork, logRequests=0;
      let tabHidden=false, rpcRequests=0, recoveryReply=null;
      Object.defineProperty(document, 'hidden', { configurable:true, get:()=>tabHidden });
      const rpc = { declare: spec => async (...args) => {
        rpcRequests++;
        if (spec.object === 'obhod') assert(spec.nobatch === true, 'Obhod RPC calls must not share a batch');
        assert(new TextEncoder().encode(JSON.stringify(args)).length<60000,'Every RPC request stays below the device parser limit');
        if(spec.method==='upload') {
          if(args[0]==='begin') {staged=[];return {ok:true,upload:'test-upload'};}
          if(args[0]==='chunk') {assert(args[3]===staged.length,'Sequential chunks');staged.push(atob(args[2]));uploadChunks++;return {ok:true};}
          return {ok:true};
        }
        if (spec.method === 'status') {
          if (failStatus) throw new Error('No related RPC reply');
          if (recoveryReply) return recoveryReply;
          return { dnsPoolReady, running, configured: true, version: 'sing-box version 1.12.22', coreFlavor, coreBusy, wireguard,
            obhodVersion:appVersion, updateBusy, updateAvailable, updateState, availableVersion:'0.1.7',jobBusy,jobState,
            ...(refreshPending ? {jobAction:'subscription-refresh', jobMessage:'Проверяем подписку…'} : jobBusy ? {jobAction:'diagnostics'} : {}),
            routeName:'Сервер из работающего ядра',routeDelay:'83',routeOk:true,routeKnown:true,routeMaxAge:90,
            routeCheckedAt:Math.floor(Date.now()/1000),routeReceivedAt:Math.floor(Date.now()/1000) };
        }
        if(spec.method==='interfaces') return {devices:[{name:'br-lan',label:'lan · br-lan · 192.0.2.1',up:true},{name:'br-guest',label:'guest · br-guest',up:true}]};
        if(spec.method==='coreVersions') return {installed:{},native:[
          {profile:'full',value:'0.2.0-r28',downloadBytes:6180274,installedBytes:16675278},
          {profile:'router',value:'0.2.0-r27',downloadBytes:4800246,installedBytes:14230498}
        ],versions:['lite','full'].flatMap(profile=>[{profile,value:'1.13.21-obhod.5',recommended:true,downloadBytes:11010846,installedBytes:31160083},{profile,value:'1.13.21-obhod.3',recommended:false,downloadBytes:11000000,installedBytes:31000000}])};
        if(spec.method==='removeCore') {removals++;coreBusy=true;return {ok:true};}
        if(spec.method==='coreSizes') return {lite:{downloadBytes:11010846,installedBytes:31160083},full:{downloadBytes:15601977,installedBytes:44487113}};
        if(spec.method==='service') {
          serviceRequests.push(args[0]);
          if(args[0]==='subscription-refresh') {
            if(rejectRefresh) return {ok:false,error:'Не удалось запустить обновление'};
            refreshPending=true;jobBusy=true;jobState='running';return {ok:true};
          }
          if(args[0]==='dns-prepare') dnsPoolReady=true;
          else running=args[0]==='start' || args[0]==='restart';
          return {ok:true};
        }
        if(spec.method==='diagnose') {diagnosticRequests.push(true);jobBusy=true;jobState='running';return {ok:true};}
        if(spec.method==='diagnostics' && diagnosticRequests.length>1) return {checks:[
          {name:'Перехват трафика',ok:true},{name:'DNS роутера',ok:true},
          {name:'Проверка через выбранное подключение',ok:null},{name:'FakeIP через DNS роутера',ok:true}]};
        if(spec.method==='diagnostics') return {checks:[{name:'HTTPS через подключение',ok:true,message:'83 мс'},{name:'DNS',ok:false,message:'Нет ответа'}],note:'Проверьте шлюз клиента.'};
        if(spec.method==='logs') {logRequests++;return {text:logBody};}
        if(spec.method==='clearLogs') {logBody='';return {ok:true};}
        if (spec.method === 'update') { updateRequests.push(args[0]); if(args[0]==='check') {updateAvailable=true; updateState='available';} else {updateBusy=true; updateState='running';} return {ok:true}; }
        if (spec.method === 'installCore') { coreRequests.push(args[0]);coreVersionRequests.push(args[1]); coreBusy = true; return { ok: true }; }
        if (spec.method === 'apply') { assert(args[0]==='' && args[2]==='test-upload','Apply references the staged profile'); applied = JSON.parse(new TextDecoder().decode(Uint8Array.from(staged.join(''),c=>c.charCodeAt(0)))); running = args[1]; saves++; return { ok: true }; }
        if (spec.method === 'stop') { running = false; return { ok: true }; }
        if (spec.method === 'subscription') return args[1]
          ? { ok: true, tunnels: [core.parseUri('vless://11111111-1111-4111-8111-111111111111@192.0.2.22:443#Managed')] }
          : { ok: true, base64: btoa(btoa('socks5://192.0.2.10:1080#Duplicate\\nsocks5://192.0.2.55:1080#New')) };
        return { ok: true };
      } };
      let systemLoads=0;
      const uci={load:async name=>{assert(name==='system','Only system timezone is read');systemLoads++;},get:()=> 'Asia/Yekaterinburg'};
      const fs = { read: async () => JSON.stringify(${JSON.stringify(saved)}) };
      const ui = { createHandlerFn: (owner, fn) => (...args) => {
        const target=args[0]?.currentTarget;
        if(target) target.disabled=true;
        handlerWork=Promise.resolve(fn.apply(owner,args)).finally(()=>{if(target)target.disabled=false;});
        return handlerWork;
      }, showModal: (_,nodes) => {modalNodes=nodes;}, hideModal: () => {modalNodes=[];},
        addNotification: (_, node) => notifications.push(node.textContent) };
      const page = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:callback=>{poller=callback;}},core,E,pageL,uci);
      document.getElementById('page').appendChild(page.render(await page.load()));
      await new Promise(resolve => { const link=page.root.querySelector('link'); if(link.sheet) resolve(); else link.onload=resolve; });
      window.obhodPage = page;
      window.setObhodTestTheme=dark=>document.documentElement.setAttribute('data-darkmode',String(dark));
      assert(page.activeTab === 'overview' && page.panels.connections.hidden, 'Only overview initially visible');
      assert(page.pageTitle.textContent==='Обзор' && page.breadcrumb.textContent==='Обзор','Mockup page heading and breadcrumb');
      assert(page.healthBadge.textContent==='Служба выключена' && page.healthNote.textContent.includes('ещё не проверены'),'No fabricated health checks');
      assert(page.footer.hidden && !page.dirty,'Clean page hides floating savebar');
      assert(!page.themeButton && !page.setTheme && !page.root.querySelector('.ob-theme-button'),'No separate Obhod theme or toggle');
      const paletteProbe=E('div',{style:'background:var(--background-color-medium);color:var(--text-color-high);border:1px solid var(--border-color-medium)'});document.body.appendChild(paletteProbe);
      const surfaces=[];
      for(const dark of [false,true]){
        setObhodTestTheme(dark);
        const probe=getComputedStyle(paletteProbe),card=getComputedStyle(page.root.querySelector('.ob-card'));
        assert(getComputedStyle(page.root).backgroundColor==='rgba(0, 0, 0, 0)','App background blends into LuCI');
        assert(getComputedStyle(page.root.querySelector('.ob-header')).backgroundColor===getComputedStyle(document.body).backgroundColor,'Sticky header uses native page background');
        assert(card.backgroundColor===probe.backgroundColor && card.borderTopColor===probe.borderTopColor,'Sections inherit native surfaces and borders');
        assert(getComputedStyle(page.root.querySelector('.ob-brand-title')).color===probe.color && !page.dirty,'Text follows native theme without dirtying settings');
        surfaces.push(card.backgroundColor);
      }
      assert(surfaces[0]!==surfaces[1],'Open page follows a native theme change');paletteProbe.remove();
      assert(page.systemTimeZone==='Asia/Yekaterinburg' && systemLoads===1,'Router system timezone read once');
      page.importToggle.click();assert(page.importDetails.open,'Import action expands existing editor');page.importToggle.click();
      page.serverFilterSelected.click();assert(page.tunnelRows.filter(row=>!row.element.hidden).length===2 && !page.dirty,'Selected server filter preserves settings');
      page.serverSearch.value='not-found';page.filterTunnels();assert(page.serverEmpty.textContent.includes('не найдены'),'Server filter combines with search');
      page.serverSearch.value='';page.serverFilterAll.click();assert(page.tunnelRows.every(row=>!row.element.hidden),'All server filter restores list');
      assert(!page.ipv6.checked && page.manageDns.checked, 'Native LuCI preserves false checkbox values');
      assert(!page.dnsMode && !page.root.textContent.includes('прежний режим'), 'FakeIP is the only DNS mode');
      function chooseCore(view,key) {
        assert(!view.kernelList.disabled,'Core selector unlocked');
        view.kernelList.value=key;
        assert(view.kernelList.value===key,'Available core '+key);
        view.kernelList.dispatchEvent(new Event('change'));
      }
      assert(page.panels.protocols.querySelectorAll('select').length===1 && page.kernelList.options.length===6,'One selector includes Native, sing-box and both sets of builds');

      page.selectTab('rules');
      assert(page.pageTitle.textContent==='Правила' && page.pageIntro.textContent.includes('Собственные домены'),'Tab heading follows navigation');
      assert(!page.cidrDetails.open && !page.remoteDetails.open && page.cidrDetails.contains(page.cidrText),'Separate collapsible IP and remote editors');
      const domainTimings=[];
      const domainQuery=query=>{page.domainSearch.value=query;page.domainSearch.dispatchEvent(new Event('input',{bubbles:true}));};
      const domainFixture=count=>Array.from({length:count},(_,i)=>'site'+String(count-i-1).padStart(5,'0')+'.example').join('\\n');
      assert(!page.domainBulk.open,'Bulk editor starts collapsed');
      for(const count of [0,1,25,26,100,1000,5000,10000]) {
        const raw=domainFixture(count);page.domainText.value=raw;page.domainPage=0;
        const coldStart=performance.now();domainQuery('');const coldRenderMs=performance.now()-coldStart;
        const start=performance.now();page.renderDomains();
        assert(page.domainRows.querySelectorAll('.ob-domain-row').length===Math.min(25,count),'Bounded DOM for '+count);
        assert(page.domainText.value===raw,'Rendering never sorts stored order for '+count);
        assert(!['auto','scroll'].includes(getComputedStyle(page.domainRows).overflowY),'No nested list scroll');
        if(count)assert(page.domainRows.querySelector('span').textContent==='site00000.example','Alphabetical presentation');
        else assert(page.domainRows.textContent.includes('Список пуст'),'Empty state');
        if(count===26){page.domainNext.click();page.domainRows.querySelector('button').click();assert(page.domainPage===0 && page.domainRows.children.length===25,'Delete last row clamps page');page.domainUndo.click();assert(page.domainText.value===raw,'Undo restores original position');}
        domainQuery('SITE000');assert(page.domainPage===0,'Search resets page');
        assert(page.domainResults.textContent==='Найдено '+Math.min(100,count)+' из '+count,'Case insensitive partial search over all pages');
        domainQuery('missing');assert(page.domainRows.textContent==='Домены не найдены','No matches');
        const searchEnd=performance.now();page.domainClear.click();assert(page.domainSearch.value==='' && document.activeElement===page.domainSearch,'Clear search retains focus');
        domainTimings.push({count,coldRenderMs:Math.round(coldRenderMs*100)/100,renderAndSearchMs:Math.round((searchEnd-start)*100)/100});
      }
      page.domainText.value='test10.example\\ntest2.example';domainQuery('');
      assert(page.domainRows.querySelector('span').textContent==='test2.example' && page.domainText.value.startsWith('test10'),'Natural presentation sort leaves canonical order intact');
      page.domainText.value=domainFixture(10000);domainQuery('');
      page.domainNext.click();assert(page.domainPager.textContent==='26–50 из 10000' && page.domainPageSelect.value==='1' && page.domainPageTotal.textContent==='из 400','Page range and count');
      page.markDirty(true);const savedFullList=page.domainText.value;
      page.domainPageSelect.value='399';page.domainPageSelect.dispatchEvent(new Event('change',{bubbles:true}));
      assert(page.domainPage===399 && page.domainPager.textContent==='9976–10000 из 10000' && !page.dirty && page.domainText.value===savedFullList,'Direct page selection preserves full configuration');
      page.domainSearch.focus();domainQuery('SITE09999.');
      assert(page.domainRows.children.length===1 && document.activeElement===page.domainSearch,'Search across all pages retains focus');
      page.domainRows.querySelector('button').click();assert(!page.domainText.value.includes('site09999.'),'Delete exact filtered domain');
      page.domainUndo.click();assert(page.domainText.value===domainFixture(10000),'Undo filtered deletion restores order');
      const beforeDuplicate=page.domainText.value;page.markDirty(true);
      page.domainEntry.value='https://SITE09999.example/path';page.addDomain();
      assert(page.domainText.value===beforeDuplicate && !page.dirty && page.domainNotice.textContent.includes('уже существует'),'Normalized duplicate is a no-op');
      page.testUrl.value='https://draft.example/check';page.testUrl.dispatchEvent(new Event('input',{bubbles:true}));
      page.domainEntry.value='https://Added.example/path';page.addDomain();
      assert(page.domainText.value.endsWith('added.example') && page.domainEntry.value==='' && page.domainSearch.value==='SITE09999.','Add normalized URL without clearing active search');
      assert(page.testUrl.value==='https://draft.example/check','Adding preserves unrelated draft');
      for(const invalid of ['192.0.2.1','2001:db8::1','192.0.2.0/24','ftp://example.org','https://user:pass@example.org']) {
        const before=page.domainText.value;page.domainEntry.value=invalid;page.addDomain();assert(page.domainText.value===before && page.domainError.textContent,'Existing domain validation: '+invalid);
      }
      page.domainBulk.open=true;const bulkNode=page.domainBulkText;
      page.domainBulkText.value=domainFixture(1000)+'\\nhttps://SITE00000.example/path';
      page.domainBulkText.dispatchEvent(new Event('input',{bubbles:true}));
      assert(!page.footer.hidden && page.footer.classList.contains('has-changes'),'Bulk draft shows floating savebar');
      const bulkDraft=page.domainBulkText.value;
      domainQuery('site00001');page.domainRows.querySelector('button').click();page.domainUndo.click();
      page.domainBulk.open=false;page.selectTab('network');page.selectTab('rules');page.domainBulk.open=true;
      assert(page.domainBulkText===bulkNode && page.domainBulkText.value===bulkDraft,'Bulk draft survives refresh, collapse, tabs, delete and undo');
      assert(page.domainText.value.includes('added.example'),'Bulk typing does not replace canonical list');
      await page.save(false);assert(saves===0 && notifications.at(-1).includes('черновик'),'Unaccepted bulk draft blocks accidental save');
      page.domainBulkReplace.click();
      assert(page.domainText.value===domainFixture(1000) && page.domainBulkReplace.disabled && page.domainNotice.textContent.includes('дублей: 1'),'Bulk replaces full unfiltered list and removes normalized duplicates');
      assert(page.testUrl.value==='https://draft.example/check','Bulk replacement preserves unrelated draft');
      page.domainBulkText.value='invalid';page.domainBulkText.dispatchEvent(new Event('input',{bubbles:true}));page.domainBulkReplace.click();
      assert(page.domainText.value===domainFixture(1000) && page.domainBulkText.value==='invalid','Invalid bulk edit is atomic and preserves draft');
      page.tunnelRows[0].input.click();page.testUrl.value='https://test.example/check';page.presetInputs.discord.click();
      page.cancelButton.click();await handlerWork;
      assert(!page.dirty && page.domainText.value==='' && page.tunnelRows[0].input.checked && !page.presetInputs.discord.checked,'Cancel restores fields, group and presets');
      assert(saves===0 && serviceRequests.length===0,'Cancel does not save or toggle the service');
      assert(page.domainBulkText.value==='' && page.domainUndo.hidden,'Cancel discards bulk draft and undo');page.domainClear.click();
      page.selectTab('network');
      assert(page.dnsServer.disabled, 'Custom DNS controls disabled initially');
      assert(page.dnsSettings.hidden, 'Disabled DNS settings do not occupy the page');
      page.dnsEnabled.click();page.dnsPreset.value='google';page.dnsPreset.dispatchEvent(new Event('change',{bubbles:true}));
      page.dnsProtocol.value='https';page.dnsProtocol.dispatchEvent(new Event('change',{bubbles:true}));page.dnsTtl.value='120';
      assert(!page.dnsSettings.hidden,'DNS settings can be expanded without losing their values');
      assert(page.dnsServer.value==='dns.google' && !page.dnsPathField.hidden, 'Desktop DNS provider and protocol settings');
      page.interfaceSelect.value='br-guest';page.interfaceSelect.dispatchEvent(new Event('change',{bubbles:true}));
      assert(page.interfaces.value==='br-lan, br-guest', 'Discovered interface added to selection');
      page.interfaceSelect.value='__manual__';page.interfaceSelect.dispatchEvent(new Event('change',{bubbles:true}));
      assert(document.activeElement===page.interfaces, 'Manual interface entry available');page.interfaces.value='br-lan';
      page.verboseLogs.click();
      page.domainText.value = 'draft.example';
      page.selectTab('connections'); page.selectTab('network'); page.selectTab('rules');
      assert(page.domainText.value === 'draft.example' && !page.panels.rules.hidden, 'Tab switches preserve drafts');
      assert(Object.values(page.panels).filter(panel=>!panel.hidden).length === 1, 'Only one tab panel visible');
      page.presetInputs.russia_inside.click();
      assert(page.presetInputs.youtube.disabled && !page.presetInputs.youtube.checked, 'Incompatible presets disabled immediately: '+JSON.stringify({region:page.presetInputs.russia_inside.checked,youtube:page.presetInputs.youtube.checked,disabled:page.presetInputs.youtube.disabled,connected:page.presetInputs.russia_inside.isConnected,html:page.panels.rules.innerHTML.slice(0,500)}));
      page.presetInputs.russia_outside.click();
      assert(!page.presetInputs.russia_inside.checked && !page.presetInputs.youtube.disabled, 'Region switch replaces prior region');
      page.serverSearch.value = '192.0.2.10:1080'; page.filterTunnels();
      assert(page.tunnelRows.filter(row=>!row.element.hidden).length === 1, 'Server search filters rows');
      page.serverSearch.value = ''; page.filterTunnels(); page.selectTab('connections');
      page.tabs.network.dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true}));
      assert(page.activeTab === 'overview' && page.tabs.overview.tabIndex === 0, 'Keyboard navigation selects accessible tabs');
      page.selectTab('connections');
      assert(!page.root.textContent.includes('[object HTML'), 'Native LuCI receives flat child arrays');
      assert(page.all.indeterminate, 'Partial group selection');
      page.all.click();
      assert(page.tunnelRows.every(row => row.input.checked) && page.all.checked, 'Select all');
      page.all.click();
      assert(page.tunnelRows.every(row => !row.input.checked), 'Clear all');
      page.all.click(); page.tunnelRows[0].input.click();
      assert(page.all.indeterminate, 'Individual change updates master checkbox');
      page.all.click();
      page.importText.value = 'https://provider.example/subscription';
      await page.importConnections();
      assert(page.profile.tunnels.length === 51 && page.importText.value === '', 'Subscription import and duplicates');
      assert(page.all.indeterminate, 'New server starts outside existing group');
      page.all.click();
      page.domainText.value = 'https://Example.org/path\\nz.example\\na.example';page.renderDomains();domainQuery('example');
      page.cidrText.value = '203.0.113.0/24';
      page.ipv6.checked = true;
      page.disableQuic.checked=true;page.downloadLists.checked=true;
      page.testUrl.value='https://test.example/check';page.interval.value='5m';page.listInterval.value='6h';
      await page.save(true);
      assert(!applied && notifications.at(-1).includes('Подготовить DNS'), 'Single DNS requires the pre-FakeIP filtering component too');
      assert(!page.dnsPrepareButton.hidden, 'DNS preparation stays visible in single-server mode');
      page.dnsPrepareButton.click();await handlerWork;
      await page.save(true);
      assert(applied && running && applied.profile.tunnels.length === 51, 'Save and start');
      assert(uploadChunks>3,'Large Unicode profile is transferred in small chunks');
      assert(applied.profile.routing.failoverTunnelIds.length === 51, 'Group saved');
      assert(applied.profile.routing.localLists[0].domains.includes('example.org'), 'URL converted to domain');
      // The pre-existing shared validator sorts on save; the editor must preserve that contract.
      assert(applied.profile.routing.localLists[0].domains.join(',')==='a.example,example.org,z.example','Filtered view saves the full list with existing shared normalization');
      assert(page.domainText.value==='https://Example.org/path\\nz.example\\na.example','Presentation leaves input order intact');
      assert(page.domainUndo.hidden,'Successful save clears deletion undo');
      const reopened=new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:()=>{}},core,E,pageL,uci);
      reopened.render([page.lastStatus,JSON.stringify(applied),'',{}, {},await rpc.declare({method:'coreVersions'})()]);
      assert(reopened.domainText.value==='a.example\\nexample.org\\nz.example' && reopened.domainRows.children.length===3,'Saved full list reopens intact');
      assert(applied.config.inbounds.find(i=>i.type==='tun').auto_redirect, 'Linux route generated');
      assert(applied.config.inbounds.find(i=>i.type==='tun').address.length === 2, 'IPv6 interception');
      assert(applied.profile.routing.dnsTtl===120 && applied.config.dns.servers.find(s=>s.tag==='proxy-dns').type==='https', 'DNS settings saved through shared generator');
      assert(applied.profile.routing.enableDiagnostics===true, 'Detailed log mode saved');
      assert(!('dnsMode' in applied.options) && applied.options.disableQuic && applied.options.downloadListsViaProxy,'Shared router options persisted');
      assert(applied.profile.routing.failoverInterval==='5m' && applied.profile.routing.updateInterval==='6h' && applied.profile.routing.testUrl==='https://test.example/check','Route check and list settings persisted');
      assert(page.saveButton.textContent==='Применить изменения' && page.applyButton.hidden && page.cancelButton.hidden,'Running service has a single apply action');
      page.serviceButton.click();await handlerWork;assert(!running && page.serviceButton.textContent==='Включить','Actual click stops service even when LuCI disables the button');
      page.serviceButton.click();await handlerWork;assert(running && serviceRequests.at(-1)==='start' && saves===1,'Separate start uses saved configuration');
      page.restartButton.click();await handlerWork;assert(running && serviceRequests.at(-1)==='restart' && saves===1,'Restart uses the saved configuration');
      assert(page.liveRoute.textContent==='Сервер из работающего ядра' && page.liveDelay.textContent.startsWith('83 мс'),'Header displays actual selected route and delay: '+page.liveRoute.textContent+' / '+page.liveDelay.textContent);
      await page.runDiagnostics();assert(diagnosticRequests.length===1 && page.diagnosticButton.disabled,'Background diagnostics starts');
      jobBusy=false;jobState='done';
      tabHidden=true;
      const busyBefore=rpcRequests;
      await poller();
      assert(rpcRequests===busyBefore && page.diagnosticButton.disabled,'Hidden pages leave a job running without polling');
      tabHidden=false;await poller();
      assert(!page.diagnosticButton.disabled && rpcRequests===busyBefore+2, 'Visible completion reads status and diagnostics once');
      assert(page.diagnosticRows.querySelector('.is-ok .ob-check-ok').textContent.includes('✓') && page.diagnosticRows.querySelector('.is-fail .ob-check-fail').textContent.includes('✕'),'Diagnostic outcomes have colored cards and text indicators');
      assert(getComputedStyle(page.diagnosticRows.querySelector('.is-ok')).borderLeftColor!==getComputedStyle(page.diagnosticRows.querySelector('.is-fail')).borderLeftColor,'Success and failure cards have different colors');
      assert(page.diagnosticRows.textContent.includes('83 мс') && logRequests===0,'Diagnostics does not fetch a collapsed journal');
      assert(page.diagnosticSummary.textContent==='1 из 2 пройдено' && page.healthBadge.textContent==='Требует внимания','Diagnostics and overview summaries reflect actual checks');
      assert(page.diagnosticRows.querySelector('details.is-ok') && !page.diagnosticRows.querySelector('details.is-ok').open,'Successful check details start collapsed');
      assert(page.diagnosticDetails.textContent.includes('Нет ответа'),'Backend diagnostic details retained');
      page.selectTab('diagnostics');await page.diagnosticsPromise;
      const priorState = page.lastStatus;
      const recoveredState = { ...priorState, backend:'native', running:true, nativeInstalled:true,
        nativeStatus: JSON.stringify({ active:'r3', generation:3, operation:10, result:'reconciled' }) };
      const pendingState = { ...recoveredState, nativeStatus: JSON.stringify({ active:'r3', generation:3, operation:9,
        result:'error', networkPending:true, error:{code:'firewall_failed',reason:'cannot acquire fw4 lock'} }) };
      const beforeRecovery = rpcRequests;
      page.updateStatus(pendingState); recoveryReply=recoveredState;
      tabHidden=true;await poller();tabHidden=false;
      assert(rpcRequests===beforeRecovery && page.nativeStatus.textContent.includes('fw4 lock'),'Hidden recovery must not poll');
      await poller();await poller();
      assert(rpcRequests===beforeRecovery+1 && page.nativeStatus.textContent.includes('reconciled') &&
        !page.nativeStatus.textContent.includes('fw4 lock'),'Stale WAN error after successful recovery');
      page.updateStatus(pendingState);recoveryReply=pendingState;
      await poller();await poller();await poller();
      assert(rpcRequests===beforeRecovery+2 && page.nativeStatus.textContent.includes('fw4 lock'),'Persistent WAN error needs one follow-up');
      page.updateStatus(recoveredState);page.updateStatus(pendingState);
      failStatus=true;await poller();failStatus=false;await poller();
      assert(rpcRequests===beforeRecovery+3 && page.nativeStatus.textContent.includes('fw4 lock'),'Unavailable RPC must not cause background polling');
      page.updateStatus(recoveredState);
      page.updateStatus({ ...pendingState, nativeStatus:JSON.stringify({networkPending:true,error:{code:'firewall_busy'}}) });
      await poller();assert(rpcRequests===beforeRecovery+3,'Ownership conflict must stay explicit');
      recoveryReply=null;page.updateStatus(priorState);
      const idleBefore=rpcRequests;
      await poller();await poller();
      assert(rpcRequests===idleBefore && logRequests===0,'An idle tab performs no RPC, including status and diagnostics');
      page.selectTab('overview');
      page.statusRefresh.click();await page.diagnosticRequest;
      assert(page.statusRefresh.disabled && page.diagnosticButton.disabled && page.healthBadge.textContent==='Идёт проверка','Overview indicates progress');
      page.statusRefresh.click();
      assert(diagnosticRequests.length===2,'Overview starts one diagnostic job even on repeated clicks');
      jobBusy=false;jobState='done';await poller();
      assert(!page.statusRefresh.disabled && page.healthBadge.textContent==='Ожидается замер' &&
        page.healthRows.textContent.includes('Проверка через выбранное подключение') &&
        !page.healthRows.textContent.includes('FakeIP') && page.healthRows.querySelectorAll('.ob-check-ok').length===3,
        'Overview reads the fresh Native report and shows service, DNS, interception and route');
      const afterRefresh=rpcRequests;await poller();
      assert(rpcRequests===afterRefresh,'Overview becomes idle after manual diagnostics');
      var logOpened=new Promise(resolve=>page.logDetails.addEventListener('toggle',resolve,{once:true}));
      page.logDetails.querySelector('summary').click();await logOpened;await page.logsPromise;
      assert(page.logText.textContent.includes('WARN') && logRequests>0,'Opening the journal loads its contents');
      page.logDetails.open=false;var beforeLogRequests=logRequests;await poller();assert(logRequests===beforeLogRequests,'Closed journal stays idle');
      await page.refreshLogs();assert(logRequests===beforeLogRequests+1,'Explicit refresh loads the journal');
      const esc=String.fromCharCode(27);
      logBody='+0000 2026-11-04 08:11:14 '+esc+'[33mWARN'+esc+'[0m [123] example: <script>alert(1)</script>\\r\\n';
      await page.refreshLogs();
      assert(page.logText.textContent==='+0500 2026-11-04 13:11:14 WARN [123] example: <script>alert(1)</script>\\n','ANSI removed and timestamp converted to router timezone');
      assert(!page.logText.querySelector('script') && logBody.includes(esc),'Log remains plain text and raw data is unchanged');
      page.tunnelRows.forEach((row, i) => { row.input.checked = i === 0; });
      await page.save(false);
      assert(saves === 1 && notifications.at(-1).includes('минимум два'), 'Incomplete group is not saved');
      assert(page.coreButton.disabled, 'Core switch disabled while routing runs');
      await page.installProtocols();
      assert(coreRequests.length === 0, 'Running service cannot switch core');
      await page.operation(rpc.declare({method:'stop'}));
      chooseCore(page,'full:1.13.21-obhod.5');
      assert(!page.packageInfo.hidden && page.protocolHelp.textContent.includes('29,7') && page.protocolHelp.textContent.includes('10,5'), 'Package sizes come from router metadata');
      await page.installProtocols();
      assert(coreVersionRequests[0]==='1.13.21-obhod.5','Selected kernel version reaches the install RPC');
      assert(coreRequests[0] === 'full' && page.coreButton.disabled, 'WireGuard installs full core asynchronously');
      page.selectTab('rules');page.domainText.value='during-install.example';page.markDirty();
      assert(!page.operationNotice.hidden && page.operationTitle.textContent.includes('протоколов') && !page.cancelButton.disabled,'Installation progress is visible on every tab and cancel remains available');
      page.cancelButton.click();await handlerWork;
      assert(page.domainText.value==='https://Example.org/path\\nz.example\\na.example' && !page.dirty && coreBusy,'Cancel restores the draft without interrupting package installation');
      await page.save(false);
      assert(saves === 1 && notifications.at(-1).includes('окончания установки'), 'Save blocked during package operation');
      coreBusy = false; coreFlavor = 'sing-box'; wireguard = true;
      page.updateStatus(await rpc.declare({method:'status'})());
      assert(page.coreButton.disabled && page.coreRefresh, 'Block a second package request until versions refresh');
      await page.coreRefresh;
      chooseCore(page,'lite:1.13.21-obhod.3');
      assert(page.coreVersionHelp.textContent.includes('отката'),'Older version explains rollback limitations');
      await page.installProtocols();
      assert(coreRequests[1] === 'lite' && coreVersionRequests[1]==='1.13.21-obhod.3', 'Proxy selection installs the chosen older tiny version');
      coreBusy = false; page.updateStatus({...await rpc.declare({method:'status'})(),coreState:'done'}); await page.coreRefresh; page.markDirty();
      await page.updateObhod('check');
      assert(updateRequests[0]==='check' && !page.updateInstall.hidden && page.updateInstall.disabled, 'Update check shows release and protects unsaved drafts');
      assert(page.updateDetails.open && page.updateBadge.textContent==='Новая версия','An available update opens the panel and remains visible in its summary');
      page.updateDetails.open=false;page.updateControls();assert(!page.updateDetails.open,'Polling respects a manually collapsed update panel');
      await page.updateObhod('install');
      assert(updateRequests.length===1, 'Unsaved draft cannot start self-update');
      page.markDirty(true); await page.updateObhod('install');
      assert(updateRequests[1]==='install' && page.updateCheck.disabled, 'Self-update starts asynchronously');
      assert(page.updateDetails.open && page.updateBadge.textContent==='Обновляется','Installation is visible and opens the update panel');
      await page.save(false);
      assert(saves===1 && notifications.at(-1).includes('обновления Обхода'), 'Save blocked during app update');
      const beforeNotifications = notifications.length;
      failStatus=true; await poller(); failStatus=false;
      assert(notifications.length===beforeNotifications && page.statusDetail.textContent.includes('Переподключаемся'), 'Temporary RPC loss during reload does not flood notifications');
      updateBusy=false;updateState='done';appVersion='0.1.6';page.updateStatus(await rpc.declare({method:'status'})());
      assert(!page.updateReload.hidden, 'Completed update offers page reload');
      var completedState=page.lastStatus;page.updateDetails.open=false;page.updateStatus(Object.assign({},completedState,{updateState:'error',updateMessage:'Проверочная ошибка'}));
      assert(page.updateDetails.open && page.updateBadge.textContent==='Ошибка' && page.updateSummaryMessage.textContent==='Проверочная ошибка','Update errors stay visible in the summary');
      page.updateStatus(completedState);
      assert(document.documentElement.scrollWidth <= window.innerWidth, 'Long names stay inside page');
      const unreadable = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,{read:async()=>{throw new Error('Denied');}},ui,{add:()=>{}},core,E,pageL,uci);
      let rejected = false;
      try { await unreadable.load(); } catch (_) { rejected = true; }
      assert(rejected, 'Unreadable saved profile must not silently become empty');
      const initial = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:()=>{}},core,E,pageL,uci);
      initial.render([{ configured: false }, '', JSON.stringify({version:1,presetIds:['discord','telegram']}), {}, {},
        await rpc.declare({method:'coreVersions'})()]);
      window.firstRunPage = initial;
      assert(initial.kernelList.value==='native' && initial.legacyControls.hidden && !initial.nativeInstall.hidden && initial.panels.protocols.contains(initial.nativeInstall),
        'Fresh LuCI opens on Native and offers installation');
      assert(page.backend.value === 'sing-box', 'Existing legacy settings have priority over the new default');
      initial.updateStatus({configured:false,backend:'native',nativeInstalled:false});
      await initial.save(false);
      assert(notifications.at(-1).includes('Установите Obhod Native'), 'Do not silently switch to a different runtime');
      initial.updateStatus({configured:false,backend:'native',nativeInstalled:true,nativeWireguard:true,version:'Obhod Native test'});
      assert(initial.nativeInstall.hidden && initial.summaryCore.textContent==='Obhod Native', 'Home tile displays the installed engine');
      chooseCore(initial,'sing-box');
      assert(initial.backend.value==='sing-box' && initial.nativeInstall.hidden, 'Manual choice is possible while stopped');

      initial.cancelChanges();
      assert(initial.kernelList.value==='native' && initial.legacyControls.hidden && !initial.dirty, 'Cancel restores the Native selector');
      assert(initial.profile.tunnels.length === 0 && initial.presetInputs.discord.checked && initial.presetInputs.telegram.checked, 'Installer defaults appear without bundled tunnels');
      assert(!initial.group.checked && !initial.ipv6.checked && !initial.presetInputs.youtube.checked, 'Fresh settings do not check every false boolean');
      const fullPage = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:()=>{}},core,E,pageL,uci);
      fullPage.render([{coreFlavor:'sing-box',configured:false},'', '', {}, {},await rpc.declare({method:'coreVersions'})()]);
      assert(fullPage.kernelList.querySelector('option[value="full:1.13.21-obhod.5"]'),'Full build remains available');
      assert(fullPage.backend.value==='native', 'An unrelated installed sing-box package is not a saved choice');
      const chosenPage = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:()=>{}},core,E,pageL,uci);
      chosenPage.render([{configured:false},'',JSON.stringify({version:1,backend:'sing-box',presetIds:[]})]);
      assert(chosenPage.backend.value==='sing-box' && chosenPage.kernelList.value!=='native','An explicit installation choice has priority');
      const chosenNative = new Function('view','rpc','fs','ui','poll','core','E','L','uci', ${JSON.stringify(source)})(view,rpc,fs,ui,{add:()=>{}},core,E,pageL,uci);
      chosenNative.render([{configured:true,backend:'native',nativeInstalled:true,running:true},JSON.stringify({...applied,backend:'native'}),JSON.stringify({version:1,backend:'sing-box',presetIds:[]})]);
      assert(chosenNative.backend.value==='native' && chosenNative.backend.disabled && chosenNative.nativeInstall.disabled,
        'Existing configuration wins over installer defaults and running service locks the selector');
      const packagePage = chosenNative;
      const installedCatalog = await rpc.declare({method:'coreVersions'})();
      installedCatalog.installed = {native:'0.2.0-r24', legacy:'1.13.21-obhod.5', legacyProfile:'full'};
      const nativeState = {configured:true, backend:'native', version:'Obhod Native 0.2.0-experimental',
        nativeInstalled:true, legacyInstalled:true, nativeWireguard:true, running:true, enabled:true,
        nativeStatus:JSON.stringify({active:'settings-revision',generation:1,result:'running',durationUs:0,oldFlows:0})};
      packagePage.coreCatalog=installedCatalog;

      packagePage.updateStatus(nativeState);
      packagePage.selectTab('protocols');
      const list = packagePage.kernelList;
      const nativeRow = () => list.querySelector('[value="native"]');
      const otherRow = () => list.querySelector('[value="sing-box"]');

      const numRequests = coreRequests.length;
      assert(nativeRow().textContent.includes('0.2.0-r24') && packagePage.nativeInstall.textContent.includes('0.2.0-r28') &&
        nativeRow().textContent.includes('Работает') && !packagePage.nativeInstall.hidden &&
        otherRow().textContent.includes('1.13.21-obhod.5'), 'A full Native install keeps its available upgrade visible beside sing-box');
      assert(!list.textContent.includes('settings-revision') && packagePage.panels.diagnostics.contains(packagePage.nativeStatus), 'Package versions do not expose configuration revisions');
      assert(packagePage.nativeInstall.disabled && list.disabled && !packagePage.dirty,
        'Running service can browse package versions without changing the profile');
      await packagePage.installNative();
      assert(coreRequests.length === numRequests, 'Running service blocks native install even when directly invoked');
      packagePage.updateStatus({...nativeState,enabled:false,running:false});
      chooseCore(packagePage,'sing-box');
      assert(packagePage.backend.value==='sing-box' && packagePage.dirty,'Use installed sing-box from the list');
      packagePage.cancelChanges();
      assert(packagePage.backend.value==='native' && !packagePage.dirty, 'Cancelling the list selection restores Native');
      assert(!packagePage.nativeInstall.disabled && !packagePage.nativeInstall.hidden,'Full r24 can update to full r28 while stopped');
      packagePage.nativeInstall.click();
      await new Promise(resolve=>setTimeout(resolve,0));
      assert(coreRequests.length===numRequests+1 && coreRequests.at(-1)==='native' && coreVersionRequests.at(-1)==='auto',
        'The visible update button requests the pinned full package');
      coreBusy=false; packagePage.updateStatus({...nativeState,enabled:false,running:false});
      await new Promise(resolve=>setTimeout(resolve,0));
      packagePage.coreCatalog=installedCatalog;
      installedCatalog.installed.native='0.2.0-r28';
      packagePage.updateStatus(nativeState);
      assert(packagePage.nativeInstall.hidden && !list.textContent.includes('Доступно обновление') &&
        list.textContent.includes('0.2.0-r28'), 'Installed latest build is not offered twice');
      installedCatalog.installed.native='0.2.0-r30';
      packagePage.updateStatus(nativeState);
      assert(packagePage.nativeInstall.hidden && !nativeRow().textContent.includes('r28'), 'Do not offer a downgrade as an update');
      installedCatalog.installed.native='0.2.0-r24';
      packagePage.updateStatus(nativeState);
      window.packagePage=packagePage;
      window.packageState=nativeState;
      assert(!initial.dnsMode,'New installations do not offer legacy DNS');
      page.tunnelRows.forEach((row,index)=>{row.input.checked=index<2;}); page.updateAll();
      page.updateStatus({running:false,version:'sing-box version 1.13.21',coreFlavor:'sing-box-tiny',wireguard:false});
      page.presetInputs.russia_inside.click();
      page.presetInputs.discord.checked=true; page.presetInputs.telegram.checked=true; page.presetInputs.google_ai.checked=true; page.updatePresets();
      page.dnsEnabled.checked=true;page.strictDns.checked=true;page.dnsPoolMode.value='parallel';
      page.dnsUpstreams.value='https://1.1.1.1/dns-query\\nhttps://1.0.0.1/dns-query';
      page.dnsBootstrapServers.value='1.1.1.1\\n8.8.8.8';page.updateDnsFields();page.markDirty();
      dnsPoolReady=false;page.updateStatus(await rpc.declare({method:'status'})());
      assert(!page.dnsPoolFields.hidden && page.dnsSingleFields.hidden,'DNS group editor replaces single-server fields');
      var beforePoolSaves=saves;
      await page.save(false);
      assert(saves===beforePoolSaves && notifications.at(-1).includes('Подготовить DNS'),'Missing DNS component is explained before save');
      page.dnsPrepareButton.click();await handlerWork;
      assert(serviceRequests.at(-1)==='dns-prepare' && !running,'DNS preparation uses the asynchronous service operation without starting a tunnel');
      await page.save(false);
      assert(saves===beforePoolSaves+1 && applied.options.dnsPoolMode==='parallel','DNS group mode and servers saved');
      assert(applied.options.dnsUpstreams.length===2 && applied.config.dns.servers.find(s=>s.tag==='proxy-dns').server_port===1154,'DNS group has the proxy gateway');
      assert(applied.options.strictDns && applied.options.bootstrapDoH.join(',')==='1.1.1.1,8.8.8.8','Strict DNS and ordered bootstrap are saved');
      assert(page.dnsPrepareButton.hidden,'Prepared DNS component no longer offers installation');
      page.updateStatus({...page.lastStatus,dnsPoolNative:true,dnsPoolReady:true});
      assert(page.dnsPrepareButton.hidden && page.dnsPrepareHint.textContent.includes('готов'),'DNS component readiness is shown independently of native pool support');
      page.dnsUpstreams.value='invalid endpoint';page.markDirty();await page.save(false);
      assert(saves===beforePoolSaves+1,'Invalid DNS group does not overwrite saved settings');
      page.cancelChanges();assert(page.dnsUpstreams.value.includes('1.0.0.1') && !page.dirty,'Cancel restores DNS group editor');
      coreBusy=false;running=false;page.updateStatus(await rpc.declare({method:'status'})());
      page.removeCoreButton.click();await handlerWork;assert(removals===0 && modalNodes.length,'Core removal asks for confirmation');
      var confirm=modalNodes[1].querySelector('button:last-child');confirm.click();await handlerWork;assert(removals===1 && coreBusy,'Confirmed removal starts an asynchronous core operation');
      coreBusy=false;coreFlavor='';page.updateStatus(await rpc.declare({method:'status'})());assert(page.removeCoreButton.disabled,'Unmanaged or absent core cannot be deleted');
      page.subscriptionEmpty.querySelector('button').click();
      assert(page.importMode.value==='managed-subscription' && page.importDetails.open,'Subscription has a direct entry point');
      page.importText.value='https://provider.example/private-subscription-token';
      page.importDetails.querySelector('button').click(); await handlerWork;
      assert(page.subscription.tunnelIds.length===1 && !page.subscriptionBody.hidden,'Managed import displays its source and ownership');
      assert(page.subscriptionMode.value==='auto' && page.subscriptionInterval.value==='6','Legacy schedule defaults to six hours');
      assert(!page.list.textContent.includes('null') && page.list.textContent.includes('Из подписки'),'Native LuCI renders server rows without null placeholders');
      assert(!page.root.textContent.includes('private-subscription-token'),'The saved token is not displayed');
      assert(page.subscriptionRefresh.disabled,'A draft must be saved before refreshing');
      page.subscriptionInterval.value='3';
      page.subscriptionInterval.dispatchEvent(new Event('input',{bubbles:true}));
      page.subscriptionInterval.dispatchEvent(new Event('change',{bubbles:true}));
      page.saveButton.click(); await handlerWork;
      assert(applied.subscription.url==='https://provider.example/private-subscription-token' && applied.subscription.intervalHours===3 &&
        !page.subscriptionRefresh.disabled,'Managed source and interval are saved with the profile');
      page.subscriptionMode.value='manual';
      page.subscriptionMode.dispatchEvent(new Event('change',{bubbles:true}));
      assert(page.subscriptionIntervalField.hidden,'Manual updates hide the interval');
      page.saveButton.click(); await handlerWork;
      assert(applied.subscription.autoUpdate===false && applied.subscription.intervalHours===3,'Manual update mode keeps the chosen interval');
      var requestsBeforeRefresh=serviceRequests.length;
      page.subscriptionRefresh.click(); page.subscriptionRefresh.click();
      await new Promise(resolve=>setTimeout(resolve,0));
      assert(serviceRequests.length===requestsBeforeRefresh+1 && serviceRequests.at(-1)==='subscription-refresh',
        'A real click starts exactly one refresh job in manual mode');
      assert(page.subscriptionRefresh.disabled && page.subscriptionDetach.disabled &&
        page.subscriptionStatus.textContent.includes('Проверяем подписку'),'Refresh and detach are blocked until the active job ends');
      refreshPending=false;jobBusy=false;jobState='done';
      await poller();
      assert(!page.subscriptionRefresh.disabled && !page.subscriptionDetach.disabled,'Both buttons are enabled after completion');
      rejectRefresh=true;
      page.subscriptionRefresh.click();
      await new Promise(resolve=>setTimeout(resolve,0));
      assert(notifications.at(-1)==='Не удалось запустить обновление' && !page.subscriptionRefresh.disabled,
        'A rejected refresh shows the error and can be retried');
      rejectRefresh=false;
      page.subscriptionDetach.click();
      assert(!page.subscription && page.profile.tunnels.some(t=>t.name==='Managed'),'Detaching a subscription retains its connections');
      page.cancelButton.click(); await handlerWork;
      assert(page.subscription && !page.dirty,'Cancel restores the subscription');
      page.subscriptionDetach.click();
      page.saveButton.click(); await handlerWork;
      assert(!applied.subscription && applied.profile.tunnels.some(t=>t.name==='Managed'),'Saving a detach keeps the imported profiles');
      page.subscriptionEmpty.querySelector('button').click();
      page.importText.value='https://provider.example/private-subscription-token';
      page.importDetails.querySelector('button').click(); await handlerWork;
      assert(page.profile.tunnels.filter(t=>t.name==='Managed').length===1,'Reattaching adopts the existing connection');
      page.subscriptionMode.value='auto';
      page.subscriptionMode.dispatchEvent(new Event('change',{bubbles:true}));
      page.saveButton.click(); await handlerWork;
      page.updateStatus({...page.lastStatus,subscriptionChecked:1796050000,subscriptionNext:1796060800});
      assert(page.subscriptionTimes.textContent.includes('Следующая проверка'),'The card shows the actual next due time');
      return { domainTimings,backendChoice:true,domainEditor:true,coreVersions:true,coreRemoval:true,serviceRestart:true,diagnosticColors:true,nativeLoader, nativeDOM: !!nativeDOM, dnsSettings: true, dnsPool: true, interfaceDiscovery: true, serviceToggle: true, diagnostics: true, logs: true, routeLatency: true, selfUpdate: true, standaloneRPC: true, idleRPC: true, pollingRecovery: true, wanRecovery: true, tabs: true, checkboxDefaults: true, presetCompatibility: true, serverSearch: true, selectAll: true, subscriptionImport: true, duplicates: true, routerConfig: true, validation: true, longNames: true, profileReadFailure: true, installerDefaults: true, protocolInstallation: true };
    })()`);
    console.log(`OPENWRT_UI_TEST ${JSON.stringify(result)}`);
    const screenshots = path.join(root, '.tmp', 'openwrt-ui-preview');
    const paint = async () => { await window.webContents.executeJavaScript('document.getAnimations().forEach(animation=>animation.finish());new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))'); await new Promise(resolve=>setTimeout(resolve,500)); };
    fs.mkdirSync(screenshots, {recursive:true});
    await window.webContents.executeJavaScript("obhodPage.domainText.value=Array.from({length:1000},(_,i)=>'site'+String(i).padStart(5,'0')+'.example').join('\\n')+'\\n'+('a'.repeat(63)+'.').repeat(3)+'example.com'; obhodPage.domainClear.click();");
    window.setContentSize(1180, 1000);
    for (const tab of ['overview','connections','rules','protocols','network','diagnostics']) {
      await window.webContents.executeJavaScript(`obhodPage.selectTab(${JSON.stringify(tab)}); scrollTo(0,0);`);
      await paint();
      if(tab==='rules'){
        const layout=await window.webContents.executeJavaScript(`(()=>{const p=obhodPage,search=p.domainSearch.getBoundingClientRect(),entry=p.domainEntry.getBoundingClientRect();return {searchRight:search.right,entryLeft:entry.left,searchWidth:search.width,entryWidth:entry.width,opacity:getComputedStyle(p.panels.rules).opacity,columns:getComputedStyle(p.domainRows).gridTemplateColumns};})()`);
        if(layout.searchRight>layout.entryLeft)throw new Error('Domain controls overlap: '+JSON.stringify(layout));
        if(layout.opacity!=='1')throw new Error('Panel not fully visible: '+JSON.stringify(layout));
      }
      const clip = tab === 'overview' ? {x:0,y:0,width:1180,height:Math.min(1000,Math.ceil(await window.webContents.executeJavaScript('obhodPage.root.getBoundingClientRect().bottom+28')))} : undefined;
      fs.writeFileSync(path.join(screenshots, 'dark-'+tab+'.png'), (await window.webContents.capturePage(clip)).toPNG());
    }
    for (const viewport of [320,390]) {
      window.setContentSize(viewport, 900);
      for (const tab of ['overview','connections','rules','protocols','network','diagnostics']) {
        const width = await window.webContents.executeJavaScript(`obhodPage.selectTab(${JSON.stringify(tab)}); scrollTo(0,0); document.documentElement.scrollWidth <= innerWidth;`);
        if (!width) throw new Error('Mobile overflow '+viewport+': '+tab);
      }
      for(const dark of [true,false]) {
        for(const open of [true,false]) {
          const fits=await window.webContents.executeJavaScript(`setObhodTestTheme(${dark});obhodPage.selectTab('rules');obhodPage.domainBulk.open=${open};document.documentElement.scrollWidth<=innerWidth;`);
          if(!fits)throw new Error('Domain editor overflow: '+JSON.stringify({viewport,dark,open}));
        }
      }
    }
    await window.webContents.executeJavaScript("obhodPage.selectTab('rules'); setObhodTestTheme(true);scrollTo(0,0);");
    await paint();fs.writeFileSync(path.join(screenshots,'mobile-rules.png'),(await window.webContents.capturePage()).toPNG());
    await window.webContents.executeJavaScript("obhodPage.selectTab('connections'); scrollTo(0,0);");
    await paint();
    fs.writeFileSync(path.join(screenshots, 'mobile-connections.png'), (await window.webContents.capturePage()).toPNG());
    window.setContentSize(1180, 1000);
    await window.webContents.executeJavaScript("setObhodTestTheme(false); obhodPage.selectTab('overview'); scrollTo(0,0);");
    await paint();
    fs.writeFileSync(path.join(screenshots, 'light-overview.png'), (await window.webContents.capturePage()).toPNG());
    await window.webContents.executeJavaScript("obhodPage.selectTab('rules');scrollTo(0,0);");
    await paint();fs.writeFileSync(path.join(screenshots,'light-rules.png'),(await window.webContents.capturePage()).toPNG());
    // A readable design preview after the long-hostname layout checks above.
    await window.webContents.executeJavaScript("obhodPage.domainText.value=Array.from({length:1000},(_,i)=>'site'+String(i).padStart(5,'0')+'.example').join('\\n');obhodPage.domainClear.click();obhodPage.domainBulk.open=false;obhodPage.cidrDetails.open=false;");
    const editorBottom=await window.webContents.executeJavaScript('Math.ceil(obhodPage.domainCard.getBoundingClientRect().bottom+20)');
    window.setContentSize(1180,editorBottom);
    for(const dark of [true,false]){
      await window.webContents.executeJavaScript(`setObhodTestTheme(${dark});scrollTo(0,0);`);await paint();
      fs.writeFileSync(path.join(screenshots,'rules-design-'+(dark?'dark':'light')+'.png'),(await window.webContents.capturePage()).toPNG());
      const sectionClip=await window.webContents.executeJavaScript('(()=>{const r=obhodPage.domainBulk.parentElement.getBoundingClientRect();return {x:Math.floor(r.x)-4,y:Math.floor(r.y)-4,width:Math.ceil(r.width)+8,height:Math.ceil(r.height)+8};})()');
      fs.writeFileSync(path.join(screenshots,'native-sections-'+(dark?'dark':'light')+'.png'),(await window.webContents.capturePage(sectionClip)).toPNG());
    }
    // Show the actual first-run selector separately from the legacy fixture.
    const installedVersion = fs.readFileSync(path.join(root, 'openwrt/obhod/files/usr/share/obhod/version'), 'utf8').trim();
    await window.webContents.executeJavaScript(`{
      const first = window.firstRunPage;
      document.getElementById('page').replaceChildren(first.root);
      first.updateStatus({configured:false,backend:'native',nativeInstalled:false,legacyInstalled:false,
        obhodVersion:${JSON.stringify(installedVersion)},running:false,enabled:false});
      first.selectTab('protocols'); setObhodTestTheme(true); scrollTo(0,0);
    }`);
    for (const width of [1180, 390, 320]) {
      window.setContentSize(width, 1000);
      await paint();
      const height = await window.webContents.executeJavaScript(`(()=>{
        const p = window.firstRunPage, button = p.nativeInstall.getBoundingClientRect();
        if (p.backend.value !== 'native' || p.nativeInstall.disabled || !button.width || !button.height ||
            button.left < 0 || button.right > innerWidth || document.documentElement.scrollWidth > innerWidth)
          throw Error('Native install action inaccessible at ' + innerWidth);
        return Math.min(innerHeight,Math.ceil(p.root.getBoundingClientRect().bottom + 28));
      })()`);
      fs.writeFileSync(path.join(screenshots, 'native-first-'+width+'.png'),
        (await window.webContents.capturePage({x:0,y:0,width,height})).toPNG());
    }
    await window.webContents.executeJavaScript("document.getElementById('page').replaceChildren(packagePage.root); packagePage.selectTab('protocols'); setObhodTestTheme(true);scrollTo(0,0)");
    for (const width of [1180,390,320]) {
      window.setContentSize(width,1100);
      await paint();
      const height=await window.webContents.executeJavaScript("(()=>{const r=packagePage.nativeInstall.getBoundingClientRect();if(!r.width || r.right>innerWidth || document.documentElement.scrollWidth>innerWidth)throw Error('Core list layout '+innerWidth);return Math.min(innerHeight,Math.ceil(packagePage.root.getBoundingClientRect().bottom+20));})()");
      fs.writeFileSync(path.join(screenshots,'kernels-upgrade-'+width+'.png'),(await window.webContents.capturePage({x:0,y:0,width,height})).toPNG());
    }
    window.setContentSize(1180,1000);
    await window.webContents.executeJavaScript("packagePage.coreCatalog.installed.native='0.2.0-r28';packagePage.updateStatus(packageState);setObhodTestTheme(false);scrollTo(0,0)");
    await paint();
    const currentHeight=await window.webContents.executeJavaScript("Math.min(innerHeight,Math.ceil(packagePage.root.getBoundingClientRect().bottom+20))");
    fs.writeFileSync(path.join(screenshots,'kernels-current.png'),(await window.webContents.capturePage({x:0,y:0,width:1180,height:currentHeight})).toPNG());
    clearTimeout(timeout); app.exit(0);
  } catch (error) { clearTimeout(timeout); console.error(error.stack || error); app.exit(1); }
});
