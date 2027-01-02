const $ = (id) => document.getElementById(id);
let config;
let presetCatalog = {};
let running = false;
let applyingRules = false;
let editingTunnelId = null;
let creatingTunnel = false;
let serviceStartedAt = null;
let diagnosticSession;
let uptimeTimer;
let ruleStatus = null;
let engineVersion = 'sing-box: версия не определена';
let publicIp = '';
let onboardingStep = 1;
let onboardingActive = false;
let onboardingWaitingForRules = false;
let routingSaveDirty = false;
let toastTimer;
let proxyImportVersion = 0;
let installedApplicationCandidates = [];
let runningApplicationCandidates = [];
let fileApplicationCandidates = [];
let selectedApplicationPaths = new Set();
let installedApplicationsLoaded = false;
let runningApplicationsLoaded = false;
let updaterState = { type: 'idle', message: 'Обновления ещё не проверялись.', version: '', checkedAt: null };
const REGIONAL_PRESETS = ['russia_inside', 'russia_outside', 'ukraine_inside'];
const ALLOWED_WITH_RUSSIA_INSIDE = new Set([
  'russia_inside', 'meta', 'twitter', 'discord', 'telegram', 'cloudflare',
  'google_ai', 'google_play', 'hetzner', 'ovh', 'hodca', 'roblox',
  'digitalocean', 'cloudfront'
]);
const INCLUDED_IN_RUSSIA_INSIDE = new Set([
  'geoblock', 'block', 'porn', 'news', 'anime', 'youtube', 'hdrezka', 'tiktok'
]);

const DNS_PRESETS = Object.freeze({
  cloudflare: { tls: 'one.one.one.one', https: ['cloudflare-dns.com', '/dns-query'] },
  google: { tls: 'dns.google', https: ['dns.google', '/dns-query'] },
  quad9: { tls: 'dns.quad9.net', https: ['dns.quad9.net', '/dns-query'] },
  'quad9-unfiltered': { tls: 'dns10.quad9.net', https: ['dns10.quad9.net', '/dns-query'] },
  adguard: { tls: 'dns.adguard-dns.com', https: ['dns.adguard-dns.com', '/dns-query'] },
  controld: { tls: 'p0.freedns.controld.com', https: ['freedns.controld.com', '/p0'] },
  'controld-ads': { tls: 'p2.freedns.controld.com', https: ['freedns.controld.com', '/p2'] }
});

const activeTunnelField = $('activeTunnel').closest('label');
const activeTunnelCaption = document.createElement('span');
activeTunnelCaption.className = 'field-caption';
activeTunnelCaption.textContent = 'Основное подключение';
activeTunnelField.firstChild.replaceWith(activeTunnelCaption);
const activeFailoverSummary = document.createElement('div');
activeFailoverSummary.className = 'route-source-summary';
activeFailoverSummary.hidden = true;
const activeFailoverCopy = document.createElement('span');
const activeFailoverTitle = document.createElement('b');
activeFailoverTitle.id = 'activeFailoverTitle';
const activeFailoverDetail = document.createElement('small');
activeFailoverDetail.id = 'activeFailoverDetail';
activeFailoverCopy.append(activeFailoverTitle, activeFailoverDetail);
const openFailoverSettings = document.createElement('button');
openFailoverSettings.type = 'button';
openFailoverSettings.className = 'route-source-action';
openFailoverSettings.textContent = 'Изменить группу';
activeFailoverSummary.append(activeFailoverCopy, openFailoverSettings);
activeTunnelField.append(activeFailoverSummary);
document.querySelector('.routing-general .panel-title h2').textContent = 'Основные параметры';
document.querySelector('#settings-routing > header p:last-child').textContent = 'Выберите, что будет работать через Обход';

function splitValues(value) {
  return String(value || '').split(/[\r\n,\s]+/).map((item) => item.trim()).filter(Boolean);
}

function toast(message, error = false) {
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').className = error ? 'show error' : 'show';
  $('toast').setAttribute('aria-live', error ? 'assertive' : 'polite');
  toastTimer = setTimeout(() => { $('toast').className = ''; }, error ? 6500 : 3000);
}

const domainPreview = document.createElement('p');
domainPreview.id = 'domainPreview';
domainPreview.className = 'domain-preview';
domainPreview.setAttribute('aria-live', 'polite');
$('localDomains').closest('label').after(domainPreview);
$('localDomains').setAttribute('aria-describedby', 'domainPreview');
$('localDomains').placeholder = 'example.com или https://example.com/page';
function updateDomainPreview() {
  try {
    const domains = normalizeDomains($('localDomains').value);
    domainPreview.textContent = domains.length
      ? `Будут добавлены: ${domains.join(', ')}. Включая все поддомены; путь страницы не учитывается.`
      : 'Вставьте домен или ссылку на сайт. Правило распространяется и на его поддомены.';
    domainPreview.classList.remove('error');
    $('localDomains').setAttribute('aria-invalid', 'false');
    return true;
  } catch (error) {
    domainPreview.textContent = error.message;
    domainPreview.classList.add('error');
    $('localDomains').setAttribute('aria-invalid', 'true');
    return false;
  }
}
$('localDomains').addEventListener('input', updateDomainPreview);
$('openJournal').addEventListener('click', () => showView('diagnostics'));

function cleanErrorMessage(error) {
  return String(error?.message || error || 'Неизвестная ошибка')
    .replace(/^Error invoking remote method '[^']+':\s*(?:Error:\s*)*/i, '')
    .replace(/^Error:\s*/i, '')
    .trim();
}

function log(message, type = 'log') {
  if (config && !config.routing.enableDiagnostics && type === 'log') return;
  const line = `[${new Date().toLocaleTimeString('ru-RU')}] ${message}`;
  $('log').textContent = `${$('log').textContent}\n${line}`.trim().slice(-18000);
  $('log').scrollTop = $('log').scrollHeight;
  if (type === 'error') toast(message, true);
}

async function guarded(action) {
  try { return await action(); }
  catch (error) { log(cleanErrorMessage(error), 'error'); return null; }
}

function activeTunnel() {
  return config.tunnels.find((item) => item.id === config.routing.activeTunnelId) || null;
}

function protocolTitle(type) {
  return { wireguard: 'WireGuard', awg: 'AmneziaWG', socks5: 'SOCKS5', http: 'HTTP-прокси', vless: 'VLESS', shadowsocks: 'Shadowsocks', trojan: 'Trojan', hysteria2: 'Hysteria2', tuic: 'TUIC', anytls: 'AnyTLS' }[type] || type;
}

function resetScroll() {
  window.scrollTo(0, 0);
  if (document.scrollingElement) document.scrollingElement.scrollTop = 0;
}

function showView(name) {
  document.querySelectorAll('.view').forEach((view) => view.classList.toggle('active', view.id === `view-${name}`));
  updateNavigation(name);
  document.querySelector('.app-shell').classList.toggle('home-active', name === 'home');
  updateRuntimeStats();
  resetScroll();
}

function showSettingsPane(name) {
  if (name === 'failover') name = 'tunnels';
  document.querySelectorAll('.settings-pane').forEach((pane) => pane.classList.toggle('active', pane.id === `settings-${name}`));
  document.querySelectorAll('.settings-tab').forEach((button) => button.classList.toggle('active', button.dataset.settingsPane === name));
  document.querySelector('.settings-tabs').hidden = ['tunnels', 'routing'].includes(name);
  document.querySelector('.routing-save-bar').hidden = ['backup', 'app', 'core'].includes(name) || (name === 'tunnels' && !routingSaveDirty);
  updateNavigation('settings');
  resetScroll();
}

function updateNavigation(view) {
  const pane = document.querySelector('.settings-pane.active')?.id.replace('settings-', '');
  const navPane = ['tunnels', 'routing'].includes(pane) ? pane : 'general';
  document.querySelectorAll('.nav-item').forEach((button) => {
    const active = button.dataset.view === view && (view !== 'settings' || button.dataset.pane === navPane);
    button.classList.toggle('active', active || (view === 'diagnostics' && button.dataset.view === 'help'));
  });
}

function renderUpdateState(state = updaterState) {
  updaterState = { ...updaterState, ...state };
  $('updateStatus').textContent = updaterState.message;
  const busy = updaterState.type === 'checking' || updaterState.type === 'downloading';
  $('checkUpdates').disabled = busy;
  $('downloadUpdate').hidden = !(updaterState.version
    && (updaterState.type === 'available' || updaterState.type === 'error'));
  $('downloadUpdate').disabled = busy;
  $('installUpdate').hidden = updaterState.type !== 'ready';
  if (updaterState.checkedAt) {
    $('lastUpdateCheck').textContent = `Последняя проверка: ${new Date(updaterState.checkedAt).toLocaleString('ru-RU')}`;
  } else {
    $('lastUpdateCheck').textContent = 'Автоматическая загрузка отключена';
  }
  const hasUpdate = Boolean(updaterState.version)
    && ['available', 'downloading', 'ready', 'error'].includes(updaterState.type);
  const dismissed = config?.routing.dismissedUpdateVersion === updaterState.version;
  const showBanner = hasUpdate && !dismissed;
  $('updateBanner').hidden = !showBanner;
  $('view-home').classList.toggle('has-update-banner', showBanner);
  $('updateBannerVersion').textContent = updaterState.version ? `v${updaterState.version}` : '';
}

let checkingCore = false;
let backend = 'sing-box';
let nativeFlavor = 'full';
const nativeAvailable = { full: false, proxy: false };
let rollingBack = false;
let canRollback = false;
function displayBackend(status) {
  if (status.backend) backend = status.backend;
  if (status.nativeFlavor) nativeFlavor = status.nativeFlavor;
  if (typeof status.nativeFull === 'boolean') nativeAvailable.full = status.nativeFull;
  if (typeof status.nativeProxy === 'boolean') nativeAvailable.proxy = status.nativeProxy;
  if (status.engineVersion) engineVersion = status.engineVersion;
  if (typeof status.canRollback === 'boolean') canRollback = status.canRollback;
  $('backendChoice').value = backend;
  $('nativeFlavor').value = nativeFlavor;
  $('nativeFlavorField').hidden = backend !== 'native';
  $('nativeDetails').hidden = backend !== 'native';
  $('coreSource').closest('section').hidden = backend !== 'sing-box';
  updateCoreControls();
  if (backend !== 'native') return;
  const n = status.native;
  $('nativeState').textContent = status.running ? 'Включено' : 'Выключено';
  $('nativeState').classList.toggle('online', status.running);
  const detail = [engineVersion.startsWith('Obhod Native ') ? engineVersion.replace(/^Obhod Native /, 'Версия ') : 'Версия не определена'];
  if (n && status.running) {
    if (n.generation) detail.push('Поколение ' + n.generation);
    if (n.pending) detail.push('Требуется перезапуск для применения изменений');
    if (n.error) detail.push(n.error.path, n.error.reason);
  }
  if (status.error) detail.push(status.error);
  $('nativeStatus').textContent = detail.filter(Boolean).join(' · ');
  $('nativeDiagnostics').hidden = !n?.active;
  $('nativeRevisions').textContent = n?.active ? [
    (status.running ? 'Активная ревизия ' : 'Последняя ревизия ') + n.active,
    n.pending && 'Ожидающая ревизия ' + n.pending,
    n.pending && 'Требуется перезапуск · ' + (n.pendingRestart || n.plan?.restart || []).join(', '),
    'Поколение ' + n.generation + ' · ' + n.result + ' · ' + (n.durationUs ?? 0) + ' мкс',
    'Соединений с прежними правилами — ' + (n.oldFlows ?? 0)
  ].filter(Boolean).join('\n') : '';
  $('nativeRollback').textContent = n?.pending ? 'Отменить ожидающие изменения' : 'Вернуть предыдущие настройки';
}
function updateCoreControls() {
  const locked = running || checkingCore || rollingBack;
  const available = nativeAvailable.full || nativeAvailable.proxy;
  const missing = backend === 'native' && !nativeAvailable[nativeFlavor];
  $('backendChoice').disabled = locked;
  $('backendChoice').querySelector('[value="native"]').disabled = !available;
  $('nativeFlavor').disabled = locked || !available;
  for (const option of $('nativeFlavor').options) option.disabled = !nativeAvailable[option.value];
  $('pickCore').disabled = $('resetCore').disabled = locked;
  $('nativeRollback').hidden = !running || !canRollback;
  $('nativeRollback').disabled = !running || checkingCore || rollingBack;
  $('backendHint').classList.toggle('warning', missing || backend === 'unknown');
  $('backendHint').textContent = checkingCore ? 'Проверяем совместимость…'
    : running ? 'Чтобы сменить ядро или набор протоколов, отключите сервис на главной странице.'
    : backend === 'unknown' ? 'Не удалось прочитать сохранённый выбор. Выберите ядро заново.'
    : missing ? 'Выбранная сборка Native недоступна. Выберите другую сборку или sing-box.'
    : !available ? 'В этой версии приложения отсутствует Obhod Native.'
    : backend === 'sing-box' ? 'sing-box поддерживает прокси, WireGuard и AmneziaWG.'
    : nativeFlavor === 'full' ? 'Экспериментальная сборка Native с поддержкой прокси, WireGuard и AmneziaWG.'
    : 'Экспериментальная сборка Native для прокси. Для WireGuard и AmneziaWG выберите полное ядро.';
  $('coreVersion').textContent = checkingCore ? 'Проверяем совместимость…' : engineVersion;
}
async function changeBackend() {
  const selected = $('backendChoice').value;
  const flavor = selected === 'native' && backend === 'native' ? $('nativeFlavor').value
    : nativeAvailable.full ? 'full' : 'proxy';
  checkingCore = true; updateCoreControls();
  try {
    if (routingSaveDirty) throw new Error('Сохраните или отмените изменения перед сменой ядра.');
    const { status, profile } = await window.obhod.chooseBackend(selected, flavor);
    config = profile;
    $('resetCore').hidden = true; $('coreSource').textContent = 'Встроенное ядро';
    displayBackend(status); renderAll();
    toast(selected === 'native' ? 'Выбрано Obhod Native · ' + (flavor === 'full' ? 'полное ядро' : 'облегчённое ядро') : 'Выбрано встроенное ядро sing-box');
  } finally {
    $('backendChoice').value = backend;
    $('nativeFlavor').value = nativeFlavor;
    checkingCore = false; updateCoreControls();
  }
}
for (const id of ['backendChoice', 'nativeFlavor']) $(id).addEventListener('change', () => guarded(changeBackend));
$('nativeRollback').addEventListener('click', () => guarded(async () => {
  if (routingSaveDirty) throw new Error('Сохраните или отмените изменения перед откатом.');
  rollingBack = true; updateCoreControls();
  try {
    const { status, profile } = await window.obhod.rollback();
    config = profile; displayBackend(status); renderAll();
    renderSubscription(await window.obhod.subscriptionStatus());
    toast(status.native?.pending ? 'Для отката выключите и снова включите Native.' : 'Native подтвердил откат');
  } finally { rollingBack = false; updateCoreControls(); }
}));
for (const id of ['pickCore', 'resetCore']) {
  $(id).addEventListener('click', async () => {
    checkingCore = true;
    updateCoreControls();
    try {
      const result = await window.obhod.selectCore(id === 'resetCore');
      if (!result) return;
      engineVersion = result.version;
      $('resetCore').hidden = !result.custom;
      $('coreSource').textContent = result.custom ? 'Выбранное ядро · до выхода из приложения' : 'Встроенное ядро';
      renderSummary();
    } catch (error) {
      toast(cleanErrorMessage(error), true);
    } finally {
      checkingCore = false;
      updateCoreControls();
    }
  });
}

function setRunning(value) {
  const stateChanged = running !== value;
  running = value;
  updateCoreControls();
  if (!running) serviceStartedAt = null;
  const tunnel = activeTunnel();
  const homeView = $('view-home');
  const appShell = document.querySelector('.app-shell');
  homeView.classList.toggle('service-running', running);
  homeView.classList.toggle('service-stopped', !running);
  appShell.classList.toggle('service-running', running);
  appShell.classList.toggle('service-stopped', !running);
  if (stateChanged) {
    const transitionClass = running ? 'service-turning-on' : 'service-turning-off';
    homeView.classList.remove('service-turning-on', 'service-turning-off');
    appShell.classList.remove('service-turning-on', 'service-turning-off');
    void homeView.offsetWidth;
    homeView.classList.add(transitionClass);
    appShell.classList.add(transitionClass);
    setTimeout(() => {
      homeView.classList.remove(transitionClass);
      appShell.classList.remove(transitionClass);
    }, 1250);
  }
  $('tunnelVisual').classList.remove('connecting');
  $('tunnelVisual').classList.toggle('running', running);
  $('sideStatus').textContent = running ? 'Сервис работает' : 'Сервис выключен';
  $('sideTunnel').textContent = config.routing.failoverEnabled
    ? `Автовыбор · ${config.routing.failoverTunnelIds.length}` : (tunnel?.name || 'Подключение не выбрано');
  $('sideDot').parentElement.classList.toggle('online', running);
  $('powerButton').classList.toggle('running', running);
  $('powerButton').setAttribute('aria-pressed', String(running));
  $('powerButton').setAttribute('aria-label', running ? 'Выключить Обход' : 'Включить Обход');
  if (!diagnosticSession || stateChanged || diagnosticSession.profile !== config ||
      diagnosticSession.started !== serviceStartedAt || diagnosticSession.backend !== backend) {
    diagnosticSession = { profile: config, started: serviceStartedAt, backend };
    publicIp = '';
    $('homeLatency').textContent = 'Не проверено';
    $('homeLatencyDetail').textContent = 'По кнопке «Проверить DNS/маршрут»';
    $('homeHealthCard').classList.remove('available', 'unavailable');
    $('homePublicIp').textContent = '—';
  }
  paintDashboard();
  updateRuntimeStats();
}

function setRoutingDirty(value) {
  routingSaveDirty = value;
  if ($('settings-tunnels').classList.contains('active')) document.querySelector('.routing-save-bar').hidden = !value;
  $('cancelRouting').disabled = !value;
  $('saveRouting').disabled = !value;
  $('routingSaveHint').textContent = value ? 'Есть несохранённые изменения' : 'Все изменения сохранены';
  document.querySelector('.routing-save-bar').classList.toggle('dirty', value);
}

// Diagnostics are explicit. Discard replies to a previous connection or profile.
async function updatePublicIp(session = diagnosticSession) {
  if (!running || session !== diagnosticSession) return;
  let value;
  try {
    value = await window.obhod.publicIp();
  } catch {
    value = '';
  }
  if (!running || session !== diagnosticSession) return;
  publicIp = value;
  $('homePublicIp').textContent = value || 'Недоступен';
}

async function updateLatency(session = diagnosticSession) {
  if (!running || session !== diagnosticSession || !config) return;
  $('homeLatencyDetail').textContent = 'Проверяем через активный маршрут…';
  try {
    const result = await window.obhod.connectionInfo(config);
    if (!running || session !== diagnosticSession) return;
    $('homeTunnel').textContent = result.name;
    $('homeTunnel').title = result.name;
    $('homeProtocol').textContent = (result.automatic ?? config.routing.failoverEnabled)
      ? `${protocolTitle(result.type)} · выбран автоматически` : protocolTitle(result.type);
    $('sideTunnel').textContent = result.name;
    const available = result.available !== false && Number.isInteger(result.latency);
    $('homeLatency').textContent = available ? `${result.latency} мс` : result.waiting ? 'Нет замера' : 'Нет ответа';
    $('homeLatencyDetail').textContent = available
      ? 'Последний замер активного маршрута'
      : result.waiting ? 'Ядро не вернуло задержку маршрута' : 'Контрольный адрес не ответил через маршрут';
    if (!available && !result.waiting) {
      $('homeIssue').querySelector('span').textContent = 'Сервер не ответил на проверку. Если сайты не открываются, попробуйте другой.';
      $('homeIssue').hidden = false;
    } else if (available) $('homeIssue').hidden = true;
    $('homeHealthCard').classList.toggle('available', available);
    $('homeHealthCard').classList.toggle('unavailable', !available && !result.waiting);
    return result;
  } catch (error) {
    if (!running || session !== diagnosticSession) return;
    $('homeLatency').textContent = 'Нет данных';
    $('homeLatencyDetail').textContent = 'Не удалось проверить активный маршрут';
    $('homeHealthCard').classList.remove('available');
    $('homeHealthCard').classList.add('unavailable');
    throw error;
  }
}

function updateRuntimeStats() {
  clearTimeout(uptimeTimer);
  if (!running || !serviceStartedAt) {
    $('homeUptime').textContent = 'Сервис остановлен';
    return;
  }
  if (document.hidden || !$('view-home').classList.contains('active')) return;
  const elapsed = Math.max(0, Date.now() - new Date(serviceStartedAt).getTime());
  if (!Number.isFinite(elapsed)) {
    $('homeUptime').textContent = 'Время запуска неизвестно';
    return;
  }
  uptimeTimer = setTimeout(updateRuntimeStats, 60000 - elapsed % 60000);
  const seconds = Math.floor(elapsed / 1000);
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  $('homeUptime').textContent = `работает ${hours ? `${hours} ч ` : ''}${minutes} мин`;
}

function setConnecting(value) {
  $('view-home').classList.toggle('service-connecting', value);
  document.querySelector('.app-shell').classList.toggle('service-connecting', value);
  $('tunnelVisual').classList.toggle('connecting', value);
  paintDashboard();
}

function paintDashboard() {
  const waiting = $('tunnelVisual').classList.contains('connecting');
  const empty = !config.tunnels.length && !running;
  $('view-home').classList.toggle('first-visit', empty);
  $('welcome').hidden = !empty;
  $('dashboard').hidden = empty;
  $('powerButton').querySelector('b').textContent = waiting ? 'Подождите…' : running ? 'Отключиться' : 'Подключиться';
  $('serviceTitle').textContent = waiting ? 'Подключаемся…' : running ? 'Обход включён' : 'Обход выключен';
  $('homeRouteStatus').textContent = waiting ? 'Проверяем настройки' : running ? 'Подключено' : 'Нет подключения';
  $('serviceText').textContent = running
    ? 'Выбранные сайты и приложения используют Обход.'
    : 'Подключите выбранные сайты и приложения. Остальной трафик пойдёт напрямую.';
  $('serverCaption').textContent = config.routing.failoverEnabled ? 'Автовыбор' : 'Выбранный сервер';
  if (empty) $('homeIssue').hidden = true;
}

function goToServers() {
  showView('settings');
  showSettingsPane('tunnels');
  $('serverFilter').value = '';
  $('countryFilter').value = '';
  filterServers();
}

$('chooseRoute').addEventListener('click', () => {
  goToServers();
  if (config.routing.failoverEnabled) showSettingsPane('failover');
});
$('tryAnother').addEventListener('click', goToServers);
$('chooseRules').addEventListener('click', () => showRoutingSection('routing'));
$('startHelp').addEventListener('click', () => showView('help'));
$('startManual').addEventListener('click', () => { goToServers(); $('newTunnel').click(); });
$('startFile').addEventListener('click', () => $('importTunnel').click());
$('startUrl').addEventListener('paste', event => {
  const text = event.clipboardData.getData('text/plain').trim();
  if (!/[\r\n]/.test(text)) return;
  event.preventDefault();
  $('importProxy').click();
  $('proxyUri').value = text;
  $('startUrl').value = '';
  renderProxyImportType();
});
$('startLink').addEventListener('submit', event => {
  event.preventDefault();
  $('importProxy').click();
  $('proxyUri').value = $('startUrl').value;
  $('startUrl').value = '';
  renderProxyImportType();
  $('saveProxyUri').focus();
});

function renderSummary() {
  const tunnel = activeTunnel();
  const tunnelTitle = config.routing.failoverEnabled
    ? `Автовыбор · ${config.routing.failoverTunnelIds.length}` : (tunnel?.name || 'Не выбран');
  $('homeTunnel').textContent = config.routing.failoverEnabled ? 'Серверов в группе · ' + config.routing.failoverTunnelIds.length : tunnelTitle;
  $('homeProtocol').textContent = config.routing.failoverEnabled ? 'Изменить состав группы' : (tunnel ? protocolTitle(tunnel.type) : '—');
  const modeTitle = { tun: 'TUN', 'system-proxy': 'Прокси Windows', 'local-proxy': 'Локальный прокси' }[config.routing.trafficMode] || 'TUN';
  $('homeMode').textContent = modeTitle;
  $('homeMode').title = modeTitle;
  $('homeTunnel').title = $('homeTunnel').textContent;
  const enabledLists = [...config.routing.localLists, ...config.routing.remoteLists].filter((item) => item.enabled).length;
  const enabledApplications = (config.routing.applicationRules || []).filter((item) => item.enabled).length;
  const configuredSources = config.routing.presetIds.length + enabledLists;
  const shownStatus = running ? ruleStatus : null;
  const sourceCount = shownStatus?.sourcesReady ?? configuredSources;
  const sourceForm = sourceCount % 10 === 1 && sourceCount % 100 !== 11
    ? 'источник'
    : ([2, 3, 4].includes(sourceCount % 10) && ![12, 13, 14].includes(sourceCount % 100) ? 'источника' : 'источников');
  $('homeRules').textContent = `${sourceCount} ${sourceForm}`;
  const entriesLabel = shownStatus?.entriesComplete === false
    ? `не менее ${shownStatus.knownEntries} записей` : `${shownStatus?.knownEntries ?? 0} записей`;
  $('homeRuleDetail').textContent = shownStatus
    ? entriesLabel
    : `Готовые наборы · ${config.routing.presetIds.length}   /   Свои списки · ${enabledLists}`;
  if (enabledApplications) $('homeRuleDetail').textContent += ` · ${enabledApplications} прилож.`;
  const hasWarnings = Boolean(shownStatus?.warnings?.length);
  $('chooseRules').classList.toggle('warning', hasWarnings);
  if (hasWarnings) $('homeRuleDetail').textContent = `${shownStatus.warnings.length} предупрежд. · ${entriesLabel}`;
  $('homePublicIp').textContent = running && publicIp ? publicIp : '—';
  $('sideTunnel').textContent = tunnelTitle;
  updateRuntimeStats();
}

const checks = new Map();

function openServerSheet(id) {
  openTunnelEditor(id);
  $('editorSheet').showModal();
  $('editorSheet').scrollTop = 0;
}

$('closeEditor').addEventListener('click', () => $('editorSheet').close());
$('editorSheet').addEventListener('close', () => {
  showFirstServer();
  if (onboardingActive && onboardingStep === 1 && !config.tunnels.length) showOnboardingStep(1);
});

const regionNames = new Intl.DisplayNames(['ru'], { type: 'region', fallback: 'none' });

// Location is a display hint from the provider, never a routing or GeoIP decision.
function serverCountry(name) {
  const flag = name.match(/\p{Regional_Indicator}{2}/u)?.[0];
  const code = flag
    ? Array.from(flag, ch => String.fromCharCode(ch.codePointAt(0) - 0x1f1e6 + 65)).join('')
    : name.match(/^\s*([A-Z]{2})(?=[\s|·:_-])/)?.[1];
  return code && regionNames.of(code) || '';
}

function filterServers() {
  const query = $('serverFilter').value.trim().toLowerCase();
  const country = $('countryFilter').value;
  let matches = 0;
  for (const source of document.querySelectorAll('.server-source')) {
    const rows = source.querySelectorAll('.server-row');
    let visible = 0;
    for (const row of rows) {
      row.hidden = !row.dataset.search.includes(query) || Boolean(country && row.dataset.country !== country);
      if (!row.hidden) visible++;
    }
    for (const group of source.querySelectorAll('.country-group')) {
      const found = group.querySelectorAll('.server-row:not([hidden])').length;
      group.hidden = !found;
      group.querySelector('summary span').textContent = group.dataset.name + ' · ' + found;
      if ((query || country) && found) group.open = true;
    }
    source.hidden = !visible;
    source.querySelector('.source-count').textContent = visible === rows.length ? visible : visible + ' из ' + rows.length;
    if ((query || country) && visible) source.open = true;
    matches += visible;
  }
  $('noMatches').hidden = !(query || country) || matches > 0;
  updateFailoverSelectionCount();
}
$('serverFilter').addEventListener('input', filterServers);
$('countryFilter').addEventListener('change', filterServers);

function makeTunnelCard(tunnel, checked) {
  const row = document.createElement('div');
  const selected = tunnel.id === config.routing.activeTunnelId;
  row.className = 'server-row';
  row.innerHTML = '<input type="checkbox" class="auto-member"><button class="tunnel-card"><span><b></b><small></small></span></button><span class="protocol"></span><button class="probe">Проверить</button><button class="pick"></button><button class="inspect" aria-label="Параметры сервера" title="Параметры сервера">•••</button>';
  const card = row.querySelector('.tunnel-card');
  const protocol = protocolTitle(tunnel.type);
  const address = (tunnel.endpointHost || tunnel.server) + ':' + (tunnel.endpointPort || tunnel.serverPort);
  row.dataset.country = serverCountry(tunnel.name) || 'Не указана';
  row.dataset.search = [tunnel.name, protocol, address, row.dataset.country].join(' ').toLowerCase();
  const member = row.querySelector('.auto-member');
  member.value = tunnel.id;
  member.checked = checked;
  member.setAttribute('aria-label', 'Автовыбор · ' + tunnel.name);
  member.addEventListener('change', () => {
    updateFailoverSelectionCount();
    setRoutingDirty(true);
  });
  card.querySelector('b').textContent = tunnel.name;
  card.querySelector('small').textContent = address;
  card.title = tunnel.name;
  row.querySelector('.protocol').textContent = protocol;
  const probe = row.querySelector('.probe');
  const pick = row.querySelector('.pick');
  const inspect = row.querySelector('.inspect');
  const key = [tunnel.id, address, config.subscriptionRevision].join('|');
  const paintProbe = () => {
    const state = checks.get(key);
    probe.textContent = state?.label || 'Проверить';
    probe.disabled = state?.busy || false;
    probe.title = state?.error || 'Проверить подключение';
    probe.classList.toggle('failed', Boolean(state?.error));
    probe.classList.toggle('passed', Boolean(state && !state.error && !state.busy));
  };
  paintProbe();
  probe.addEventListener('click', async () => {
    checks.set(key, { busy: true, label: 'Проверяем…' });
    paintProbe();
    try {
      const result = await window.obhod.testTunnel(tunnel);
      checks.set(key, { label: result.latency + ' мс' });
    } catch (error) {
      const message = cleanErrorMessage(error);
      checks.set(key, { label: 'Нет ответа', error: message });
      toast(message + ' Попробуйте другой сервер.', true);
    }
    if (row.isConnected) paintProbe();
    else renderServerCards();
  });
  pick.disabled = selected;
  pick.textContent = selected ? '✓ Основной' : 'Выбрать';
  pick.addEventListener('click', () => selectServer(tunnel.id));
  inspect.addEventListener('click', () => openServerSheet(tunnel.id));
  card.addEventListener('click', () => openServerSheet(tunnel.id));
  return row;
}

function groupByCountry(rows, container) {
  if (rows.length < 8) return rows;
  const groups = new Map();
  for (const row of rows) {
    const name = row.dataset.country;
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name).push(row);
  }
  // Avoid repeating a heading for every single-server location.
  if (groups.size < 2 || ![...groups.values()].some(items => items.length > 1)) return rows;
  const singles = [];
  for (const [name, items] of groups) {
    if (items.length > 1) continue;
    singles.push(items[0]);
    groups.delete(name);
  }
  const names = [...groups.keys()].sort((a, b) => a.localeCompare(b, 'ru'));
  if (singles.length) {
    names.push('Другие локации');
    groups.set('Другие локации', singles);
  }
  const expanded = new Set([...container.querySelectorAll('details[open]')].map(group => group.dataset.name));
  return names.map(name => {
    const group = document.createElement('details');
    group.className = 'country-group';
    group.dataset.name = name;
    group.open = expanded.has(name);
    const heading = document.createElement('summary');
    heading.innerHTML = '<span></span><small></small>';
    group.append(heading, ...groups.get(name));
    return group;
  });
}

function renderServerCards(selection = new Set([...document.querySelectorAll('.auto-member:checked')].map(input => input.value))) {
  const managed = new Set(config.subscriptionIds);
  const countries = new Map();
  for (const fromSubscription of [true, false]) {
    const source = $(fromSubscription ? 'managedServers' : 'personalServers');
    const rows = config.tunnels.filter(item => managed.has(item.id) === fromSubscription)
      .map(item => makeTunnelCard(item, selection.has(item.id)));
    for (const row of rows) {
      const country = row.dataset.country;
      countries.set(country, (countries.get(country) || 0) + 1);
    }
    const container = source.querySelector('.server-items');
    container.replaceChildren(...(fromSubscription ? groupByCountry(rows, container) : rows));
  }
  const filter = $('countryFilter');
  const previous = filter.value;
  filter.replaceChildren(new Option('Все страны', ''));
  for (const country of [...countries.keys()].sort((a,b) => a.localeCompare(b, 'ru'))) {
    filter.add(new Option(country + ' · ' + countries.get(country), country));
  }
  filter.hidden = countries.size < 2;
  if (!filter.hidden && countries.has(previous)) filter.value = previous;
  $('tunnelCards').querySelector('.draft')?.remove();
  if (creatingTunnel) {
    const draft = document.createElement('div');
    draft.className = 'tunnel-card draft active';
    const badge = document.createElement('span'); badge.className = 'draft-label'; badge.textContent = 'СОЗДАЁТСЯ';
    const name = document.createElement('b'); name.textContent = 'Новое подключение';
    const hint = document.createElement('small'); hint.textContent = 'Черновик ещё не сохранён';
    draft.append(badge, name, hint);
    $('tunnelCards').prepend(draft);
  }
  filterServers();
  const empty = !config.tunnels.length && !creatingTunnel;
  $('tunnelEmpty').hidden = !empty;
  $('serverFilter').disabled = empty;
  if (empty) $('noMatches').hidden = true;
  $('tunnelEditor').hidden = empty;
  $('tunnelCount').textContent = String(config.tunnels.length);
}

function renderTunnels() {
  renderServerCards(new Set(config.routing.failoverTunnelIds));
  const select = $('activeTunnel');
  select.replaceChildren();
  if (!config.tunnels.length) {
    const option = document.createElement('option'); option.value = ''; option.textContent = 'Сначала создайте туннель'; select.append(option);
  } else {
    for (const tunnel of config.tunnels) {
      const option = document.createElement('option'); option.value = tunnel.id; option.textContent = tunnel.name; select.append(option);
    }
    select.value = config.routing.activeTunnelId || config.tunnels[0].id;
  }
  updateFailoverSelectionCount();
}

function updateFailoverSelectionCount() {
  const inputs = [...document.querySelectorAll('.auto-member')];
  const count = inputs.filter((input) => input.checked).length;
  $('failoverSelectedCount').textContent = `Выбрано: ${count}`;
  const visible = inputs.filter(input => !input.closest('.server-row').hidden);
  const selected = visible.filter(input => input.checked).length;
  $('failoverSelectAll').checked = visible.length > 0 && selected === visible.length;
  $('failoverSelectAll').indeterminate = selected > 0 && selected < visible.length;
  $('failoverSelectAll').disabled = visible.length === 0;
  $('failoverSelectAll').nextElementSibling.textContent = visible.length === inputs.length ? 'Выбрать все' : 'Все найденные';
  const toggle = $('failoverEnabled');
  $('tunnelCards').classList.toggle('automatic', toggle.checked);
  for (const country of document.querySelectorAll('.country-group')) {
    const label = country.querySelector('summary small');
    const selectedHere = country.querySelectorAll('.server-row:not([hidden]) .auto-member:checked').length;
    label.textContent = toggle.checked ? 'В автовыборе · ' + selectedHere : '';
  }
  $('failoverSelectAll').closest('.failover-group-actions').hidden = !toggle.checked;
  $('useServer').hidden = creatingTunnel || !editingTunnelId || toggle.checked || editingTunnelId === config.routing.activeTunnelId;
  toggle.disabled = inputs.length < 2 && !toggle.checked;
  toggle.closest('label').querySelector('small').textContent = toggle.disabled
    ? 'Доступен, когда есть хотя бы два сервера.'
    : toggle.checked ? (count < 2 ? 'Отметьте хотя бы два сервера.' : 'Обход проверяет отмеченные серверы и выбирает быстрый и доступный.')
      : 'Если сервер перестанет отвечать, Обход сможет выбрать другой.';
  document.querySelector('#settings-failover > details').hidden = !toggle.checked;
}

function emptyTunnel() {
  return { id: crypto.randomUUID(), type: 'wireguard', name: '', privateKey: '', addresses: [], dns: [], mtu: 1408,
    peerPublicKey: '', preSharedKey: '', endpointHost: '', endpointPort: 51820,
    allowedIps: ['0.0.0.0/0', '::/0'], keepalive: 25, networkFamily: 'ipv4',
    jc: 0, jmin: 0, jmax: 0, s1: 0, s2: 0, s3: 0, s4: 0,
    h1: '', h2: '', h3: '', h4: '', i1: '', i2: '', i3: '', i4: '', i5: '',
    server: '', serverPort: 443, username: '', uuid: '', password: '', method: 'chacha20-ietf-poly1305',
    flow: '', tlsEnabled: false, realityEnabled: false, serverName: '', insecure: false,
    fingerprint: 'chrome', realityPublicKey: '', realityShortId: '', transportType: 'none', transportPath: '', transportHost: '',
    obfsType: 'none', obfsPassword: '', upMbps: 0, downMbps: 0, congestionControl: 'cubic', udpRelayMode: 'native',
    zeroRttHandshake: false, idleSessionCheckInterval: '30s', idleSessionTimeout: '30s', minIdleSession: 0 };
}

function renderProtocolFields(type) {
  const wireguard = ['wireguard', 'awg'].includes(type);
  const shadowsocks = type === 'shadowsocks';
  const hysteria2 = type === 'hysteria2';
  const tuic = type === 'tuic';
  const anytls = type === 'anytls';
  const basicProxy = ['socks5', 'http'].includes(type);
  const socks5 = type === 'socks5';
  const modernTls = hysteria2 || tuic || anytls;
  $('wireguardFields').hidden = !wireguard;
  $('proxyFields').hidden = wireguard;
  $('awgFields').hidden = type !== 'awg';
  $('proxyUsernameLabel').hidden = !basicProxy;
  $('proxyCredentialLabel').firstChild.textContent = ['vless', 'tuic'].includes(type) ? 'UUID' : (basicProxy ? 'Пароль (необязательно)' : 'Пароль');
  $('proxySecondaryCredentialLabel').hidden = !tuic;
  $('proxyMethodLabel').hidden = type !== 'shadowsocks';
  $('proxyFlowLabel').hidden = type !== 'vless';
  $('proxyReality').closest('label').hidden = type !== 'vless';
  $('proxyRealityKey').closest('label').hidden = type !== 'vless';
  $('proxyShortId').closest('label').hidden = type !== 'vless';
  $('proxyTls').closest('label').hidden = shadowsocks || socks5;
  $('proxyTls').disabled = modernTls;
  if (modernTls) $('proxyTls').checked = true;
  $('proxySni').closest('label').hidden = shadowsocks || socks5;
  $('proxyFingerprint').closest('label').hidden = shadowsocks || hysteria2 || tuic || basicProxy;
  $('proxyInsecure').closest('label').hidden = shadowsocks || socks5;
  $('proxyTransport').closest('label').hidden = shadowsocks || modernTls || basicProxy;
  $('proxyPath').closest('label').hidden = shadowsocks || modernTls || basicProxy;
  $('proxyHost').closest('label').hidden = shadowsocks || modernTls || basicProxy;
  $('proxyObfsTypeLabel').hidden = !hysteria2;
  $('proxyObfsPasswordLabel').hidden = !hysteria2;
  $('proxyUpMbpsLabel').hidden = !hysteria2;
  $('proxyDownMbpsLabel').hidden = !hysteria2;
  $('proxyCongestionLabel').hidden = !tuic;
  $('proxyUdpRelayLabel').hidden = !tuic;
  $('proxyZeroRttLabel').hidden = !tuic;
  $('proxyIdleCheckLabel').hidden = !anytls;
  $('proxyIdleTimeoutLabel').hidden = !anytls;
  $('proxyMinIdleLabel').hidden = !anytls;
}

function showFirstServer() {
  const id = config.routing.activeTunnelId || config.tunnels[0]?.id;
  if (id) openTunnelEditor(id);
  else { editingTunnelId = null; creatingTunnel = false; renderTunnels(); }
}

function openTunnelEditor(id = null, imported = null) {
  const tunnel = imported || config.tunnels.find((item) => item.id === id) || emptyTunnel();
  const managed = config.subscriptionIds?.includes(id) === true;
  editingTunnelId = id;
  creatingTunnel = !id;
  $('tunnelType').value = tunnel.type || 'wireguard';
  renderProtocolFields($('tunnelType').value);
  $('tunnelEditor').classList.toggle('creating', creatingTunnel);
  $('tunnelEditor').classList.toggle('editing', !creatingTunnel);
  $('tunnelEditorEyebrow').textContent = creatingTunnel ? 'СОЗДАНИЕ' : 'СЕРВЕР';
  $('tunnelEditorTitle').textContent = creatingTunnel ? 'Новое подключение' : tunnel.name;
  $('tunnelEditorHint').textContent = creatingTunnel
    ? 'Создаётся отдельный профиль — существующие подключения не изменятся.'
    : protocolTitle(tunnel.type) + ' · ' + (tunnel.endpointHost || tunnel.server) + ':' + (tunnel.endpointPort || tunnel.serverPort);
  $('tunnelEditorMode').textContent = creatingTunnel ? 'НОВЫЙ' : 'СОХРАНЁН';
  if (managed) {
    $('tunnelEditorHint').textContent = 'Параметры загружаются из подписки.';
    $('tunnelEditorMode').textContent = 'ПОДПИСКА';
  }
  $('tunnelName').value = tunnel.name;
  $('tunnelAddresses').value = (tunnel.addresses || []).join(', ');
  $('tunnelPrivateKey').value = tunnel.privateKey || '';
  $('tunnelDns').value = (tunnel.dns || []).join(', ');
  $('tunnelMtu').value = tunnel.mtu || 1408;
  $('peerPublicKey').value = tunnel.peerPublicKey || '';
  $('preSharedKey').value = tunnel.preSharedKey || '';
  $('endpointHost').value = tunnel.endpointHost || '';
  $('endpointPort').value = tunnel.endpointPort || 51820;
  $('allowedIps').value = (tunnel.allowedIps || ['0.0.0.0/0', '::/0']).join(', ');
  $('keepalive').value = tunnel.keepalive ?? 25;
  $('networkFamily').value = tunnel.networkFamily || 'ipv4';
  for (const field of ['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5']) {
    $(`awg${field[0].toUpperCase()}${field.slice(1)}`).value = tunnel[field] ?? '';
  }
  $('proxyServer').value = tunnel.server || '';
  $('proxyPort').value = tunnel.serverPort || (tunnel.type === 'socks5' ? 1080 : (tunnel.type === 'http' ? 8080 : 443));
  $('proxyUsername').value = tunnel.username || '';
  $('proxyCredential').value = ['vless', 'tuic'].includes(tunnel.type) ? (tunnel.uuid || '') : (tunnel.password || '');
  $('proxySecondaryCredential').value = tunnel.type === 'tuic' ? (tunnel.password || '') : '';
  $('proxyMethod').value = tunnel.method || 'chacha20-ietf-poly1305';
  $('proxyFlow').value = tunnel.flow || '';
  $('proxyTls').checked = tunnel.tlsEnabled === true;
  $('proxyReality').checked = tunnel.realityEnabled === true;
  $('proxySni').value = tunnel.serverName || '';
  $('proxyFingerprint').value = tunnel.fingerprint || 'chrome';
  $('proxyRealityKey').value = tunnel.realityPublicKey || '';
  $('proxyShortId').value = tunnel.realityShortId || '';
  $('proxyTransport').value = tunnel.transportType || 'none';
  $('proxyPath').value = tunnel.transportPath || '';
  $('proxyHost').value = tunnel.transportHost || '';
  $('proxyInsecure').checked = tunnel.insecure === true;
  $('proxyObfsType').value = tunnel.obfsType || 'none';
  $('proxyObfsPassword').value = tunnel.obfsPassword || '';
  $('proxyUpMbps').value = tunnel.upMbps || 0;
  $('proxyDownMbps').value = tunnel.downMbps || 0;
  $('proxyCongestion').value = tunnel.congestionControl || 'cubic';
  $('proxyUdpRelay').value = tunnel.udpRelayMode || 'native';
  $('proxyZeroRtt').checked = tunnel.zeroRttHandshake === true;
  $('proxyIdleCheck').value = tunnel.idleSessionCheckInterval || '30s';
  $('proxyIdleTimeout').value = tunnel.idleSessionTimeout || '30s';
  $('proxyMinIdle').value = tunnel.minIdleSession || 0;
  $('serverDetails').open = creatingTunnel;
  $('serverDetails').hidden = managed;
  $('tunnelEditorFields').inert = managed;
  clearTunnelFieldErrors();
  $('saveTunnel').hidden = managed;
  $('deleteTunnel').hidden = !id || managed;
  $('tunnelTestResult').hidden = true;
  renderServerCards();
}

function diagnosticsReport() {
  const safeLog = $('log').textContent
    .replace(/(?:vless|trojan|ss|hysteria2|hy2|tuic|anytls|socks5|socks|https?):\/\/\S+/gi, '[ссылка подключения скрыта]')
    .replace(/(private[_ -]?key|password|username|uuid)\s*[:=]\s*\S+/gi, '$1: [скрыто]');
  const tunnel = activeTunnel();
  return [
    'Диагностический отчёт Обхода',
    `Версия: ${$('appVersion').textContent}`,
    `Ядро: ${engineVersion}`,
    `Система: ${navigator.userAgent}`,
    `Внешний IP системы: ${publicIp || 'не определён'}`,
    `Сервис: ${running ? 'работает' : 'выключен'}`,
    `Режим: ${config.routing.trafficMode}`,
    `Подключение: ${tunnel ? `${tunnel.name} (${protocolTitle(tunnel.type)})` : 'не выбрано'}`,
    `Пресеты: ${config.routing.presetIds.length}`,
    `Списки: ${config.routing.localLists.length + config.routing.remoteLists.length}`,
    `Приложения: ${(config.routing.applicationRules || []).filter((item) => item.enabled).map((item) => item.path.split(/[\\/]/).pop()).join(', ') || 'нет'}`,
    `Подготовлено записей: ${ruleStatus?.knownEntries ?? 'сервис не запускался'}`,
    `Предупреждения списков: ${ruleStatus?.warnings?.join(' | ') || 'нет'}`,
    '', 'Журнал:', safeLog
  ].join('\n');
}

function clearTunnelFieldErrors() {
  document.querySelectorAll('#tunnelEditor .field-error').forEach((label) => {
    label.classList.remove('field-error');
    label.removeAttribute('data-error');
  });
}

function markTunnelFieldError(id, message = 'Обязательное поле') {
  const label = $(id)?.closest('label');
  if (!label) return;
  label.classList.add('field-error');
  label.dataset.error = message;
}

function validateTunnelRequiredFields(tunnel) {
  const missing = [];
  const requireField = (valid, id, title) => {
    if (valid) return;
    markTunnelFieldError(id);
    missing.push({ id, title });
  };
  const wireguard = ['wireguard', 'awg'].includes(tunnel.type);
  requireField(Boolean(tunnel.name.trim()), 'tunnelName', 'название');
  if (wireguard) {
    requireField(tunnel.addresses.length > 0, 'tunnelAddresses', 'адрес интерфейса');
    requireField(Boolean(tunnel.privateKey), 'tunnelPrivateKey', 'приватный ключ');
    requireField(Boolean(tunnel.peerPublicKey), 'peerPublicKey', 'публичный ключ сервера');
    requireField(Boolean(tunnel.endpointHost), 'endpointHost', 'Endpoint');
  } else {
    requireField(Boolean(tunnel.server), 'proxyServer', 'сервер');
    if (['vless', 'tuic'].includes(tunnel.type)) requireField(Boolean(tunnel.uuid), 'proxyCredential', 'UUID');
    if (['trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls'].includes(tunnel.type)) {
      requireField(Boolean(tunnel.password), tunnel.type === 'tuic' ? 'proxySecondaryCredential' : 'proxyCredential', 'пароль');
    }
    if (tunnel.type === 'hysteria2' && tunnel.obfsType !== 'none') {
      requireField(Boolean(tunnel.obfsPassword), 'proxyObfsPassword', 'пароль обфускации');
    }
    if (tunnel.realityEnabled) requireField(Boolean(tunnel.realityPublicKey), 'proxyRealityKey', 'ключ Reality');
  }
  if (!missing.length) return tunnel;
  $(missing[0].id)?.focus();
  throw new Error(`Заполните обязательные поля: ${missing.map((item) => item.title).join(', ')}.`);
}

function showTunnelFieldError(message) {
  message = cleanErrorMessage(message);
  const type = $('tunnelType').value;
  const wireguard = ['wireguard', 'awg'].includes(type);
  const mappings = [
    [/назван/i, 'tunnelName'], [/адрес сервера|IP-адрес сервера/i, wireguard ? 'endpointHost' : 'proxyServer'],
    [/порт/i, wireguard ? 'endpointPort' : 'proxyPort'], [/UUID/i, 'proxyCredential'],
    [/имя пользов|логин/i, 'proxyUsername'], [/парол/i, type === 'tuic' ? 'proxySecondaryCredential' : 'proxyCredential'], [/публичн.*ключ|Reality/i, $('proxyReality').checked ? 'proxyRealityKey' : 'peerPublicKey'],
    [/приватн.*ключ/i, 'tunnelPrivateKey'], [/адрес интерфейса|IPv4-адрес/i, 'tunnelAddresses'], [/Allowed IP/i, 'allowedIps']
  ];
  const match = mappings.find(([pattern]) => pattern.test(message));
  if (!match) return;
  const input = $(match[1]);
  const label = input?.closest('label');
  if (!label) return;
  label.classList.add('field-error');
  label.dataset.error = message;
  input.focus();
}

function tunnelFromEditor() {
  const type = $('tunnelType').value;
  return {
    id: editingTunnelId || crypto.randomUUID(), type, name: $('tunnelName').value,
    addresses: splitValues($('tunnelAddresses').value), privateKey: $('tunnelPrivateKey').value,
    dns: splitValues($('tunnelDns').value), mtu: Number($('tunnelMtu').value),
    peerPublicKey: $('peerPublicKey').value, preSharedKey: $('preSharedKey').value,
    endpointHost: $('endpointHost').value, endpointPort: Number($('endpointPort').value),
    allowedIps: splitValues($('allowedIps').value), keepalive: Number($('keepalive').value),
    networkFamily: $('networkFamily').value,
    ...Object.fromEntries(['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4'].map((field) =>
      [field, Number($(`awg${field[0].toUpperCase()}${field.slice(1)}`).value)])),
    ...Object.fromEntries(['h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5'].map((field) =>
      [field, $(`awg${field[0].toUpperCase()}${field.slice(1)}`).value])),
    server: $('proxyServer').value, serverPort: Number($('proxyPort').value), username: $('proxyUsername').value,
    uuid: ['vless', 'tuic'].includes(type) ? $('proxyCredential').value : '',
    password: type === 'tuic' ? $('proxySecondaryCredential').value : (type === 'vless' ? '' : $('proxyCredential').value),
    method: $('proxyMethod').value, flow: $('proxyFlow').value,
    tlsEnabled: $('proxyTls').checked || $('proxyReality').checked, realityEnabled: $('proxyReality').checked,
    serverName: $('proxySni').value, fingerprint: $('proxyFingerprint').value,
    realityPublicKey: $('proxyRealityKey').value, realityShortId: $('proxyShortId').value,
    transportType: $('proxyTransport').value, transportPath: $('proxyPath').value,
    transportHost: $('proxyHost').value, insecure: $('proxyInsecure').checked,
    obfsType: $('proxyObfsType').value, obfsPassword: $('proxyObfsPassword').value,
    upMbps: Number($('proxyUpMbps').value), downMbps: Number($('proxyDownMbps').value),
    congestionControl: $('proxyCongestion').value, udpRelayMode: $('proxyUdpRelay').value,
    zeroRttHandshake: $('proxyZeroRtt').checked, idleSessionCheckInterval: $('proxyIdleCheck').value,
    idleSessionTimeout: $('proxyIdleTimeout').value, minIdleSession: Number($('proxyMinIdle').value)
  };
}

function makePreset(id, title) {
  const russiaInside = config.routing.presetIds.includes('russia_inside');
  const incompatible = russiaInside && id !== 'russia_inside' && !ALLOWED_WITH_RUSSIA_INSIDE.has(id);
  const label = document.createElement('label');
  label.className = `preset${config.routing.presetIds.includes(id) ? ' selected' : ''}${incompatible ? ' disabled' : ''}`;
  const input = document.createElement('input'); input.type = 'checkbox'; input.checked = config.routing.presetIds.includes(id); input.disabled = incompatible;
  const name = document.createElement('b'); name.textContent = title;
  const file = document.createElement('small');
  file.textContent = incompatible
    ? (INCLUDED_IN_RUSSIA_INSIDE.has(id) ? 'Уже входит в Russia inside' : 'Несовместимо с Russia inside')
    : `${id}.srs`;
  input.addEventListener('change', () => {
    if (input.checked) {
      if (id === 'russia_inside') {
        const removed = config.routing.presetIds.filter((item) => !ALLOWED_WITH_RUSSIA_INSIDE.has(item));
        config.routing.presetIds = config.routing.presetIds.filter((item) => ALLOWED_WITH_RUSSIA_INSIDE.has(item));
        if (removed.length) toast(`Russia inside заменяет: ${removed.map((item) => presetCatalog[item] || item).join(', ')}`);
      } else if (REGIONAL_PRESETS.includes(id)) {
        config.routing.presetIds = config.routing.presetIds.filter((item) => !REGIONAL_PRESETS.includes(item));
      } else if (config.routing.presetIds.includes('russia_inside') && !ALLOWED_WITH_RUSSIA_INSIDE.has(id)) {
        toast('Сначала отключите Russia inside.', true);
        renderPresets();
        return;
      }
      config.routing.presetIds = [...new Set([...config.routing.presetIds, id])];
    }
    else config.routing.presetIds = config.routing.presetIds.filter((item) => item !== id);
    renderPresets(); renderSummary(); setRoutingDirty(true);
  });
  label.append(input, name, file); return label;
}

function renderPresets() {
  $('presetNotice').hidden = !config.routing.presetIds.includes('russia_inside');
  $('presetGrid').replaceChildren(...Object.entries(presetCatalog).map(([id, title]) => makePreset(id, title)));
  $('presetCount').textContent = String(config.routing.presetIds.length);
}

function listCard(list, type) {
  const card = document.createElement('article'); card.className = 'list-card';
  const head = document.createElement('div'); head.className = 'list-card-head';
  const name = document.createElement('b'); name.textContent = list.name;
  const toggle = document.createElement('i'); toggle.className = `switch${list.enabled ? ' on' : ''}`;
  toggle.addEventListener('click', () => { list.enabled = !list.enabled; renderLists(); setRoutingDirty(true); });
  head.append(name, toggle);
  const info = document.createElement('p');
  info.textContent = type === 'local' ? `${list.domains.length} доменов · ${list.cidrs.length} подсетей` : list.url;
  const actions = document.createElement('div'); actions.className = 'list-card-actions';
  const kind = document.createElement('small'); kind.textContent = type === 'local' ? 'Локальное хранение' : (list.kind === 'cidrs' ? 'Подсети' : 'Домены');
  const buttons = document.createElement('span');
  const edit = document.createElement('button'); edit.textContent = 'Изменить';
  const remove = document.createElement('button'); remove.textContent = 'Удалить';
  edit.addEventListener('click', () => type === 'local' ? openLocalDialog(list) : openRemoteDialog(list));
  remove.addEventListener('click', () => {
    const collection = type === 'local' ? config.routing.localLists : config.routing.remoteLists;
    const index = collection.findIndex((item) => item.id === list.id); if (index >= 0) collection.splice(index, 1); renderLists(); renderSummary(); setRoutingDirty(true);
  });
  buttons.append(edit, remove); actions.append(kind, buttons); card.append(head, info, actions); return card;
}

function renderLists() {
  $('localListCards').replaceChildren(...config.routing.localLists.map((list) => listCard(list, 'local')));
  $('remoteListCards').replaceChildren(...config.routing.remoteLists.map((list) => listCard(list, 'remote')));
}

function applicationRuleCard(rule) {
  const card = document.createElement('article');
  card.className = `application-rule-card${rule.enabled ? '' : ' disabled'}`;
  const copy = document.createElement('div'); copy.className = 'application-rule-copy';
  const name = document.createElement('b'); name.textContent = rule.name;
  const applicationPath = document.createElement('small');
  applicationPath.textContent = rule.path; applicationPath.title = rule.path;
  copy.append(name, applicationPath);
  if (rule.needsReview) {
    const notice = document.createElement('span'); notice.className = 'review-required';
    notice.textContent = 'После импорта: проверьте путь к программе перед включением.'; copy.append(notice);
  }

  const controls = document.createElement('div'); controls.className = 'application-rule-controls';
  const action = document.createElement('select'); action.setAttribute('aria-label', `Маршрут для ${rule.name}`);
  action.append(new Option('Через туннель', 'proxy'), new Option('Напрямую', 'direct'));
  action.value = rule.action;
  action.addEventListener('change', () => {
    rule.action = action.value; renderSummary(); setRoutingDirty(true);
  });
  const enabledLabel = document.createElement('label'); enabledLabel.className = 'application-rule-enabled';
  const enabled = document.createElement('input'); enabled.type = 'checkbox'; enabled.checked = rule.enabled;
  const enabledText = document.createElement('span'); enabledText.textContent = 'Включено';
  enabled.addEventListener('change', () => {
    if (enabled.checked) delete rule.needsReview;
    rule.enabled = enabled.checked; card.classList.toggle('disabled', !rule.enabled);
    renderSummary(); setRoutingDirty(true);
  });
  enabledLabel.append(enabled, enabledText);
  const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'ghost'; remove.textContent = 'Удалить';
  remove.addEventListener('click', () => {
    const index = config.routing.applicationRules.findIndex((item) => item.id === rule.id);
    if (index >= 0) config.routing.applicationRules.splice(index, 1);
    renderApplicationRules(); renderSummary(); setRoutingDirty(true);
  });
  controls.append(action, enabledLabel, remove);
  card.append(copy, controls);
  return card;
}

function renderApplicationRules() {
  const rules = config.routing.applicationRules || [];
  $('applicationRuleCards').replaceChildren(...rules.map(applicationRuleCard));
  $('applicationRuleEmpty').hidden = rules.length > 0;
  $('applicationRuleCount').textContent = String(rules.length);
  const tunEnabled = $('trafficMode').value === 'tun';
  $('applicationModeNotice').hidden = tunEnabled;
  $('applicationRuleCards').classList.toggle('inactive', !tunEnabled);
}

function applicationPathKey(value) { return String(value || '').toLowerCase(); }

function displayApplicationPath(value) {
  return String(value || '').replace(/^([a-z]:\\Users\\)[^\\]+\\/i, '$1…\\');
}

function renderApplicationPickerList(container, applications, query = '') {
  const existing = new Set((config.routing.applicationRules || []).map((item) => applicationPathKey(item.path)));
  const normalizedQuery = String(query).trim().toLowerCase();
  const filtered = applications.filter((application) => !normalizedQuery
    || `${application.name} ${application.path}`.toLowerCase().includes(normalizedQuery));
  const rows = filtered.map((application) => {
    const key = applicationPathKey(application.path);
    const alreadyAdded = existing.has(key);
    const row = document.createElement('label'); row.className = `application-picker-item${alreadyAdded ? ' added' : ''}`;
    const checkbox = document.createElement('input'); checkbox.type = 'checkbox';
    checkbox.checked = selectedApplicationPaths.has(key); checkbox.disabled = alreadyAdded;
    checkbox.addEventListener('change', () => {
      if (checkbox.checked) selectedApplicationPaths.add(key); else selectedApplicationPaths.delete(key);
      updateApplicationPickerSelection();
    });
    const copy = document.createElement('span');
    const name = document.createElement('b'); name.textContent = application.name;
    const details = document.createElement('small'); details.textContent = displayApplicationPath(application.path);
    details.title = displayApplicationPath(application.path);
    copy.append(name, details);
    const state = document.createElement('em');
    state.textContent = alreadyAdded ? 'Уже добавлено'
      : (application.source === 'file' ? 'Выбран файл'
        : (application.source === 'installed' ? 'Установлено'
          : (application.processCount > 1 ? `${application.processCount} процессов` : 'Запущено')));
    row.append(checkbox, copy, state);
    return row;
  });
  container.replaceChildren(...rows);
  if (!rows.length) {
    const empty = document.createElement('p'); empty.className = 'application-picker-empty';
    empty.textContent = normalizedQuery ? 'Ничего не найдено.' : 'Подходящие приложения не найдены.';
    container.append(empty);
  }
}

function updateApplicationPickerSelection() {
  const count = selectedApplicationPaths.size;
  $('addSelectedApplications').disabled = count === 0;
  $('addSelectedApplications').textContent = count ? `Добавить выбранные · ${count}` : 'Добавить выбранные';
}

function renderApplicationPicker() {
  renderApplicationPickerList($('installedApplicationList'), installedApplicationCandidates, $('installedApplicationSearch').value);
  renderApplicationPickerList($('runningApplicationList'), runningApplicationCandidates, $('runningApplicationSearch').value);
  renderApplicationPickerList($('fileApplicationList'), fileApplicationCandidates);
  updateApplicationPickerSelection();
}

async function refreshInstalledApplicationPicker() {
  $('refreshInstalledApplications').disabled = true;
  $('installedApplicationStatus').textContent = 'Собираем установленные приложения…';
  try {
    installedApplicationCandidates = await window.obhod.installedApplications();
    installedApplicationsLoaded = true;
    $('installedApplicationStatus').textContent = installedApplicationCandidates.length
      ? `Найдено приложений: ${installedApplicationCandidates.length}`
      : 'Установленные приложения с доступным исполняемым файлом не найдены.';
    renderApplicationPicker();
  } catch (error) {
    $('installedApplicationStatus').textContent = `Не удалось получить список: ${error.message}`;
    toast(error.message, true);
  } finally {
    $('refreshInstalledApplications').disabled = false;
  }
}

async function refreshRunningApplicationPicker() {
  $('refreshRunningApplications').disabled = true;
  $('runningApplicationStatus').textContent = 'Ищем запущенные приложения…';
  try {
    runningApplicationCandidates = await window.obhod.runningApplications();
    runningApplicationsLoaded = true;
    $('runningApplicationStatus').textContent = runningApplicationCandidates.length
      ? `Найдено приложений: ${runningApplicationCandidates.length}`
      : 'Запущенные пользовательские приложения не найдены.';
    renderApplicationPicker();
  } catch (error) {
    $('runningApplicationStatus').textContent = `Не удалось получить список: ${error.message}`;
    toast(error.message, true);
  } finally {
    $('refreshRunningApplications').disabled = false;
  }
}

function showApplicationPickerPane(name) {
  document.querySelectorAll('.application-picker-tab').forEach((button) => button.classList.toggle('active', button.dataset.applicationPickerPane === name));
  document.querySelectorAll('.application-picker-pane').forEach((pane) => pane.classList.toggle('active', pane.id === `application-picker-${name}`));
  if (name === 'installed' && !installedApplicationsLoaded) refreshInstalledApplicationPicker();
  if (name === 'running' && !runningApplicationsLoaded) refreshRunningApplicationPicker();
}

function openApplicationPicker() {
  installedApplicationCandidates = [];
  runningApplicationCandidates = [];
  fileApplicationCandidates = [];
  selectedApplicationPaths = new Set();
  installedApplicationsLoaded = false;
  runningApplicationsLoaded = false;
  $('installedApplicationSearch').value = '';
  $('runningApplicationSearch').value = '';
  $('installedApplicationStatus').textContent = 'Загрузка списка…';
  $('runningApplicationStatus').textContent = 'Список ещё не загружен.';
  showApplicationPickerPane('installed');
  renderApplicationPicker();
  $('applicationPickerDialog').showModal();
}

function renderRoutingSettings() {
  $('updateInterval').value = config.routing.updateInterval;
  $('listenPort').value = config.routing.listenPort;
  $('trafficMode').value = config.routing.trafficMode;
  $('strictRoute').checked = config.routing.strictRoute;
  renderTrafficMode();
  renderApplicationRules();
  $('enableDiagnostics').checked = config.routing.enableDiagnostics === true;
  $('launchAtLogin').checked = config.routing.launchAtLogin === true;
  $('startOnLaunch').checked = config.routing.startOnLaunch === true;
  $('failoverEnabled').checked = config.routing.failoverEnabled === true;
  updateFailoverSelectionCount();
  const failoverNames = config.routing.failoverTunnelIds
    .map((id) => config.tunnels.find((item) => item.id === id)?.name)
    .filter(Boolean);
  activeTunnelCaption.textContent = config.routing.failoverEnabled ? 'Маршрут трафика' : 'Основное подключение';
  $('activeTunnel').hidden = config.routing.failoverEnabled;
  activeFailoverSummary.hidden = !config.routing.failoverEnabled;
  activeFailoverTitle.textContent = `Автоматический выбор · ${failoverNames.length}`;
  activeFailoverDetail.textContent = failoverNames.join(' · ') || 'Серверы группы не выбраны';
  activeFailoverDetail.title = activeFailoverDetail.textContent;
  $('failoverInterval').value = config.routing.failoverInterval || '15s';
  $('failoverTolerance').value = String(config.routing.failoverTolerance || 80);
  $('testUrl').value = config.routing.testUrl || 'https://www.gstatic.com/generate_204';
  $('dnsResolverEnabled').checked = config.routing.dnsResolverEnabled === true;
  $('dnsProtocol').value = config.routing.dnsProtocol || 'tls';
  $('dnsServer').value = config.routing.dnsServer || 'one.one.one.one';
  $('dnsBootstrap').value = (config.routing.dnsBootstrapServers || ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4']).join(', ');
  $('dnsPath').value = config.routing.dnsPath || '/dns-query';
  $('dnsTtl').value = config.routing.dnsTtl || 60;
  $('dnsPreset').value = detectDnsPreset();
  renderDnsResolverState();
  $('diagnosticsNotice').textContent = config.routing.enableDiagnostics
    ? 'Подробная запись включена: журнал содержит события подключений и работы правил.'
    : 'Подробная запись выключена — отображаются только основные события и ошибки.';
  $('diagnosticsNotice').classList.toggle('enabled', config.routing.enableDiagnostics === true);
}

function renderTrafficMode() {
  const mode = $('trafficMode').value;
  $('strictRouteLabel').hidden = mode !== 'tun';
  $('listenPortLabel').hidden = mode === 'tun';
  $('listenPortTitle').textContent = mode === 'system-proxy' ? 'Порт системного прокси Windows' : 'Порт локального прокси';
  $('listenPortHelp').textContent = mode === 'system-proxy'
    ? 'Используется приложениями, которые читают системные настройки Windows.'
    : 'Укажите этот порт в программе, которая должна подключаться к прокси вручную.';
  $('trafficModeHelp').textContent = {
    tun: 'Перехватывает TCP, UDP и DNS. Требуются права администратора.',
    'system-proxy': 'Для браузеров и программ, использующих настройки прокси Windows.',
    'local-proxy': `Ручное подключение программ к 127.0.0.1:${$('listenPort').value || 2080}.`
  }[mode];
  if (config) {
    $('applicationModeNotice').hidden = mode === 'tun';
    $('applicationRuleCards').classList.toggle('inactive', mode !== 'tun');
  }
}

function showRuleList(name) {
  for (const button of document.querySelectorAll('[data-rules]')) {
    const active = button.dataset.rules === name;
    document.querySelector('#settings-routing .' + button.dataset.rules).hidden = !active;
    button.setAttribute('aria-pressed', String(active));
  }
}
document.querySelectorAll('[data-rules]').forEach(button => {
  button.addEventListener('click', () => showRuleList(button.dataset.rules));
});

function showRoutingSection(name) {
  showView('settings');
  showSettingsPane({ service: 'general', lists: 'routing' }[name] || name);
  if (name === 'lists') showRuleList('site-lists');
}

function renderDnsResolverState() {
  const enabled = $('dnsResolverEnabled').checked;
  const isHttps = $('dnsProtocol').value === 'https';
  $('dnsResolverStatus').textContent = enabled ? 'Включён' : 'Выключен';
  $('dnsResolverStatus').classList.toggle('online', enabled);
  document.querySelector('.dns-resolver-panel').classList.toggle('enabled', enabled);
  $('dnsPathLabel').hidden = !isHttps;
  for (const id of ['dnsPreset', 'dnsProtocol', 'dnsServer', 'dnsPath', 'dnsTtl', 'testDns']) $(id).disabled = !enabled;
}

function dnsPresetValues(name, protocol = $('dnsProtocol').value) {
  const preset = DNS_PRESETS[name];
  if (!preset) return null;
  if (protocol === 'https') return { server: preset.https[0], path: preset.https[1] };
  return { server: preset.tls, path: '/dns-query' };
}

function applyDnsPreset() {
  const values = dnsPresetValues($('dnsPreset').value);
  if (!values) return;
  $('dnsServer').value = values.server;
  $('dnsPath').value = values.path;
  $('dnsTestResult').textContent = 'Настройки изменены — можно проверить задержку';
  $('dnsTestResult').className = 'dns-test-result';
  renderDnsResolverState();
}

function detectDnsPreset() {
  const protocol = $('dnsProtocol').value;
  for (const name of Object.keys(DNS_PRESETS)) {
    const values = dnsPresetValues(name, protocol);
    if (values.server === $('dnsServer').value
      && (protocol !== 'https' || values.path === $('dnsPath').value)) return name;
  }
  return 'custom';
}

function openLocalDialog(list = null) {
  $('localDialogTitle').textContent = list ? list.name : 'Новый список';
  $('localListId').value = list?.id || '';
  $('localListName').value = list?.name || '';
  $('localDomains').value = (list?.domains || []).join('\n');
  $('localCidrs').value = (list?.cidrs || []).join('\n');
  updateDomainPreview();
  $('localDialog').showModal();
}

function openRemoteDialog(list = null) {
  $('remoteDialogTitle').textContent = list ? list.name : 'Новый URL';
  $('remoteListId').value = list?.id || '';
  $('remoteListName').value = list?.name || '';
  $('remoteListUrl').value = list?.url || '';
  $('remoteListKind').value = list?.kind || 'domains';
  $('remoteDialog').showModal();
}

async function persist(message = 'Изменения сохранены') {
  const saved = await window.obhod.saveProfile(config);
  if (!saved) return;
  config = saved; renderChangedServers(); toast(message);
}

function renderAll() {
  renderTunnels(); renderPresets(); renderLists(); renderRoutingSettings(); renderSummary(); setRunning(running);
}

document.querySelectorAll('.nav-item').forEach((button) => button.addEventListener('click', () => {
  showView(button.dataset.view);
  if (button.dataset.pane) showSettingsPane(button.dataset.pane);
}));
document.querySelectorAll('.settings-tab').forEach((button) => button.addEventListener('click', () => showSettingsPane(button.dataset.settingsPane)));
document.querySelectorAll('.routing-section-tab').forEach((button) => {
  button.addEventListener('click', () => showRoutingSection(button.dataset.routingSectionTarget));
});
openFailoverSettings.addEventListener('click', () => {
  showRoutingSection('failover');
});
function selectServer(id) {
  if (routingSaveDirty) {
    toast('Сначала сохраните или отмените изменения настроек.');
    return;
  }
  $('editorSheet').close();
  $('activeTunnel').value = id;
  setRoutingDirty(true);
  $('saveRouting').click();
}
$('useServer').addEventListener('click', () => selectServer(editingTunnelId));
$('failoverEnabled').addEventListener('change', () => {
  if ($('failoverEnabled').checked && document.querySelectorAll('.auto-member:checked').length < 2) {
    for (const input of document.querySelectorAll('.auto-member')) input.checked = true;
  }
  updateFailoverSelectionCount();
});
$('failoverSelectAll').addEventListener('change', () => {
  for (const input of document.querySelectorAll('.server-row:not([hidden]) .auto-member')) input.checked = $('failoverSelectAll').checked;
  updateFailoverSelectionCount();
});
document.querySelectorAll('dialog .close[value="cancel"], dialog .dialog-actions button[value="cancel"]').forEach((button) => {
  button.addEventListener('click', (event) => {
    event.preventDefault();
    if (button.closest('dialog') === $('proxyDialog') && $('proxyUri').disabled) return;
    button.closest('dialog').close('cancel');
  });
});
$('runDiagnostics').addEventListener('click', () => guarded(async () => {
  const button = $('runDiagnostics');
  const session = diagnosticSession;
  button.disabled = true; button.textContent = 'Проверяем…';
  try {
    const version = await window.obhod.engineVersion();
    engineVersion = version;
    log(`Ядро: ${version}`, 'status');
    const dnsResult = await window.obhod.testDns({
      protocol: config.routing.dnsProtocol, server: config.routing.dnsServer,
      bootstrapServers: config.routing.dnsBootstrapServers, path: config.routing.dnsPath
    });
    log(`DNS: ${dnsResult.latency} мс, ответ от ${dnsResult.address}`, 'status');
    if (session !== diagnosticSession) return;
    if (running) {
      const route = await updateLatency(session);
      if (!route) return;
      const latency = route.latency == null ? 'замера пока нет' : `${route.latency} мс`;
      log(`Маршрут: ${route.name} (${protocolTitle(route.type)}), сервер ${route.host}, ${latency}`, 'status');
      await updatePublicIp(session);
      if (session !== diagnosticSession) return;
      log(`Внешний IP системы: ${publicIp || 'не определён'}`, 'status');
    } else {
      log('Маршрут: сервис выключен, проверка активного туннеля пропущена.', 'status');
    }
  } finally {
    button.disabled = false; button.textContent = 'Проверить DNS/маршрут';
  }
}));
$('clearLog').addEventListener('click', () => { $('log').textContent = ''; });
$('copyLog').addEventListener('click', () => guarded(async () => {
  await window.obhod.copyDiagnostics(diagnosticsReport()); toast('Диагностический отчёт скопирован');
}));
$('exportLog').addEventListener('click', () => guarded(async () => {
  const result = await window.obhod.exportDiagnostics(diagnosticsReport());
  if (result?.exported) toast('Диагностический отчёт сохранён');
}));
$('newTunnel').addEventListener('click', () => openServerSheet(null));
$('tunnelEditor').addEventListener('input', (event) => {
  const label = event.target.closest('label.field-error');
  if (!label) return;
  label.classList.remove('field-error');
  label.removeAttribute('data-error');
});
$('tunnelType').addEventListener('change', () => {
  const type = $('tunnelType').value;
  if (['vless', 'trojan', 'hysteria2', 'tuic', 'anytls'].includes(type)) $('proxyTls').checked = true;
  else if (type === 'socks5') {
    $('proxyTls').checked = false;
    $('proxyPort').value = 1080;
  } else if (type === 'http') {
    $('proxyTls').checked = false;
    $('proxyPort').value = 8080;
  }
  renderProtocolFields(type);
});
$('cancelTunnel').addEventListener('click', () => $('editorSheet').close());
$('proxyDialog').addEventListener('close', () => {
  if (onboardingActive && onboardingStep === 1 && !config.tunnels.length) showOnboardingStep(1);
});
$('testTunnel').addEventListener('click', () => guarded(async () => {
  const testedId = editingTunnelId;
  const button = $('testTunnel');
  const resultBox = $('tunnelTestResult');
  clearTunnelFieldErrors();
  button.disabled = true; button.textContent = 'Проверяем…';
  resultBox.hidden = false; resultBox.className = 'test-result pending'; resultBox.textContent = 'Проверяем конфигурацию и адрес сервера…';
  try {
    const result = await window.obhod.testTunnel(validateTunnelRequiredFields(tunnelFromEditor()));
    if (testedId !== editingTunnelId) return;
    resultBox.className = 'test-result success';
    resultBox.textContent = `${result.message} ${result.latency} мс`;
  } catch (error) {
    if (testedId !== editingTunnelId) return;
    const message = cleanErrorMessage(error);
    if (!document.querySelector('#tunnelEditor .field-error')) showTunnelFieldError(message);
    resultBox.className = 'test-result error';
    resultBox.textContent = message + (config.tunnels.length > 1
      ? ' Выберите другой сервер в списке и нажмите «Проверить».'
      : ' Проверьте интернет и уточните у провайдера, действует ли ссылка.');
    throw error;
  } finally {
    button.disabled = false; button.textContent = 'Проверить';
  }
}));
$('saveTunnel').addEventListener('click', () => guarded(async () => {
  clearTunnelFieldErrors();
  try {
    const tunnel = validateTunnelRequiredFields(tunnelFromEditor());
    const index = config.tunnels.findIndex((item) => item.id === editingTunnelId);
    if (index >= 0) config.tunnels[index] = tunnel; else config.tunnels.push(tunnel);
    if (!config.routing.activeTunnelId) config.routing.activeTunnelId = tunnel.id;
    editingTunnelId = tunnel.id;
    creatingTunnel = false;
    checks.clear();
    await persist('Подключение сохранено');
    $('editorSheet').close();
    openTunnelEditor(tunnel.id);
    if (onboardingActive) showOnboardingStep(2);
  } catch (error) {
    if (!document.querySelector('#tunnelEditor .field-error')) showTunnelFieldError(cleanErrorMessage(error));
    throw error;
  }
}));
$('deleteTunnel').addEventListener('click', () => guarded(async () => {
  config.tunnels = config.tunnels.filter((item) => item.id !== editingTunnelId);
  if (config.routing.activeTunnelId === editingTunnelId) config.routing.activeTunnelId = config.tunnels[0]?.id || null;
  editingTunnelId = null; await persist('Туннель удалён'); $('editorSheet').close(); showFirstServer();
}));
$('importTunnel').addEventListener('click', () => $('tunnelFile').click());

function renderSubscription(status) {
  const { subscription, busy, pending } = status;
  $('subscriptionSettings').hidden = !subscription;
  document.querySelector('.subscription-panel').hidden = !subscription;
  $('proxyImportType').querySelector('[value="managed"]').disabled = Boolean(subscription);
  for (const id of ['subscriptionInterval', 'refreshSubscription', 'detachSubscription']) {
    $(id).disabled = busy;
  }
  if (!subscription) return;
  $('providerName').textContent = subscription.host;
  $('subscriptionTitle').textContent = subscription.failed ? 'Ошибка обновления подписки' : 'Обновление и настройки подписки';
  $('subscriptionHost').textContent = `${subscription.host} · серверов: ${subscription.count}`;
  $('subscriptionInterval').value = String(subscription.interval);
  const date = value => new Date(value).toLocaleString();
  const details = [];
  if (busy) details.push('Обновляем список…');
  else if (subscription.checkedAt) details.push(`${subscription.failed ? 'Ошибка обновления' : 'Список проверен'} · ${date(subscription.checkedAt)}`);
  if (subscription.nextAt && !busy) details.push(`Следующая проверка · ${date(subscription.nextAt)}`);
  if (pending) details.push('Новый список будет загружен при следующем запуске Обхода.');
  if (subscription.failed && subscription.reason) details.push(subscription.reason);
  $('subscriptionStatus').textContent = details.join(' · ');
}

async function updateSubscriptionView(status) {
  renderSubscription(status);
  const revision = status.subscription?.revision || '';
  if (!config || revision === (config.subscriptionRevision || '')) return;
  const saved = await window.obhod.loadProfile();
  if (saved.subscriptionRevision === config.subscriptionRevision) return;
  const editingManaged = config.subscriptionIds?.includes(editingTunnelId);
  config = { ...config, tunnels: saved.tunnels, subscriptionIds: saved.subscriptionIds,
    subscriptionRevision: saved.subscriptionRevision, profileRevision: saved.profileRevision, routing: {
      ...config.routing, activeTunnelId: saved.routing.activeTunnelId, failoverEnabled: saved.routing.failoverEnabled,
      failoverTunnelIds: saved.routing.failoverTunnelIds
    } };
  if (editingManaged || (!editingTunnelId && !creatingTunnel)) {
    if (saved.tunnels.some(item => item.id === editingTunnelId)) openTunnelEditor(editingTunnelId);
    else showFirstServer();
  }
  renderChangedServers();
}

function renderChangedServers() {
  paintDashboard();
  if (!routingSaveDirty) return renderAll();
  // Keep the pending route and group while the list of available servers changes.
  const selected = $('activeTunnel').value;
  const group = new Set([...document.querySelectorAll('.auto-member:checked')].map(input => input.value));
  renderTunnels();
  renderSummary();
  if ([...$('activeTunnel').options].some(option => option.value === selected)) $('activeTunnel').value = selected;
  for (const input of document.querySelectorAll('.auto-member')) input.checked = group.has(input.value);
  updateFailoverSelectionCount();
}

window.obhod.onSubscriptionEvent(status => guarded(() => updateSubscriptionView(status)));
$('refreshSubscription').addEventListener('click', () => guarded(() => window.obhod.refreshSubscription()));
$('detachSubscription').addEventListener('click', () => guarded(() => window.obhod.detachSubscription()));
$('subscriptionInterval').addEventListener('change', () => guarded(async () => {
  try { await window.obhod.setSubscriptionInterval(Number($('subscriptionInterval').value)); }
  finally { renderSubscription(await window.obhod.subscriptionStatus()); }
}));

function importMode() {
  const choice = $('proxyImportType').value;
  const text = $('proxyUri').value.trim();
  if (choice !== 'auto') return choice;
  if (!text) return 'auto';
  if (/[\r\n]/.test(text) || !text.includes('://')) return 'subscription';
  if (/^https:\/\//i.test(text)) {
    try {
      const url = new URL(text);
      if (url.username || url.password || (url.port && url.pathname === '/' && !url.search)) return 'connection';
    } catch { return 'managed'; }
    return $('subscriptionSettings').hidden ? 'managed' : 'subscription';
  }
  return 'connection';
}

function renderProxyImportType() {
  const mode = importMode();
  const hints = {
    auto: 'Подойдут ссылка на сервер, HTTPS-ссылка подписки, список ссылок или Base64.',
    managed: 'Подписка V2Ray · Обход сохранит ссылку и будет обновлять серверы каждые 6 часов. Для HTTPS-прокси выберите «Отдельный сервер».',
    subscription: (!$('subscriptionSettings').hidden ? 'Одна подписка уже подключена. ' : '') + 'Добавим серверы один раз, без обновлений. Повторы пропустим.',
    connection: 'Добавим один сервер без обновлений. Если это подписка, выберите её в списке выше.'
  };
  $('proxyImportHint').textContent = hints[mode];
  $('saveProxyUri').disabled = !$('proxyUri').value.trim();
  $('saveProxyUri').textContent = { managed: 'Подключить подписку', subscription: 'Импортировать один раз', connection: 'Добавить сервер' }[mode] || 'Добавить';
  $('proxyImportError').hidden = true;
}
$('proxyUri').addEventListener('input', renderProxyImportType);
$('proxyImportType').addEventListener('change', renderProxyImportType);
$('importProxy').addEventListener('click', () => {
  proxyImportVersion += 1;
  $('serverFilter').value = '';
  $('countryFilter').value = '';
  filterServers();
  $('proxyUri').value = '';
  $('proxyImportType').value = 'auto';
  $('proxyImportType').disabled = false;
  $('proxyUri').disabled = false;
  $('saveProxyUri').disabled = false;
  $('saveProxyUri').textContent = 'Импортировать';
  renderProxyImportType();
  $('proxyDialog').showModal();
  $('proxyUri').focus();
});
$('proxyDialog').addEventListener('close', () => { proxyImportVersion += 1; $('proxyUri').value = ''; });
$('proxyDialog').addEventListener('cancel', event => { if ($('proxyUri').disabled) event.preventDefault(); });
$('saveProxyUri').addEventListener('click', (event) => guarded(async () => {
  event.preventDefault();
  const version = proxyImportVersion;
  const button = $('saveProxyUri');
  if (button.disabled) return;
  button.disabled = true; button.textContent = 'Загрузка…';
  $('proxyImportType').disabled = true; $('proxyUri').disabled = true;
  $('proxyImportError').hidden = true;
  try {
    if (importMode() === 'managed') {
      await window.obhod.attachSubscription($('proxyUri').value.trim());
      await updateSubscriptionView(await window.obhod.subscriptionStatus());
      openTunnelEditor(config.subscriptionIds[0]);
      $('proxyDialog').close();
      toast('Подписка подключена · серверов: ' + config.subscriptionIds.length);
      if (onboardingActive) showOnboardingStep(2);
      return;
    }
    const subscription = importMode() === 'subscription';
    const result = subscription
      ? await window.obhod.importSubscription($('proxyUri').value, config.tunnels)
      : { tunnels: [await window.obhod.parseProxy($('proxyUri').value, 'Импортированное подключение')], duplicates: 0 };
    if (version !== proxyImportVersion || !$('proxyDialog').open) return;
    if (!result.tunnels.length) {
      $('proxyImportError').textContent = 'Все подключения из подписки уже добавлены.';
      $('proxyImportError').hidden = false;
      return;
    }
    const candidate = structuredClone(config);
    candidate.tunnels.push(...result.tunnels);
    if (!candidate.routing.activeTunnelId) candidate.routing.activeTunnelId = result.tunnels[0].id;
    const saved = await window.obhod.saveProfile(candidate);
    if (!saved) return;
    config = saved;
    editingTunnelId = result.tunnels[0].id;
    renderChangedServers(); openTunnelEditor(editingTunnelId);
    $('proxyDialog').close();
    toast(subscription ? `Добавлено подключений: ${result.tunnels.length}. Пропущено дубликатов: ${result.duplicates}.`
      : `${protocolTitle(result.tunnels[0].type)} импортирован`);
    if (onboardingActive) showOnboardingStep(2);
  } catch (error) {
    if (version === proxyImportVersion && $('proxyDialog').open) {
      $('proxyImportError').textContent = cleanErrorMessage(error) + ' Проверьте, скопирована ли ссылка целиком, или измените способ добавления.';
      $('proxyImportError').hidden = false;
    }
    throw error;
  } finally {
    if (version === proxyImportVersion) {
      button.disabled = false; button.textContent = 'Повторить';
      $('proxyImportType').disabled = false; $('proxyUri').disabled = false;
    }
  }
}));
$('tunnelFile').addEventListener('change', (event) => guarded(async () => {
  const file = event.target.files?.[0]; if (!file) return;
  if (file.size > 131072) throw new Error('Конфигурация больше 128 КБ.');
  const tunnel = await window.obhod.parseTunnel(await file.text(), file.name);
  config.tunnels.push(tunnel); if (!config.routing.activeTunnelId) config.routing.activeTunnelId = tunnel.id;
  editingTunnelId = tunnel.id; await persist(`${protocolTitle(tunnel.type)}-конфигурация импортирована`); openTunnelEditor(tunnel.id);
  if (onboardingActive) showOnboardingStep(2);
  event.target.value = '';
}));
$('addApplicationRule').addEventListener('click', openApplicationPicker);
document.querySelectorAll('.application-picker-tab').forEach((button) => {
  button.addEventListener('click', () => showApplicationPickerPane(button.dataset.applicationPickerPane));
});
$('installedApplicationSearch').addEventListener('input', renderApplicationPicker);
$('runningApplicationSearch').addEventListener('input', renderApplicationPicker);
$('refreshInstalledApplications').addEventListener('click', () => refreshInstalledApplicationPicker());
$('refreshRunningApplications').addEventListener('click', () => refreshRunningApplicationPicker());
$('browseApplicationFiles').addEventListener('click', () => guarded(async () => {
  const selected = await window.obhod.selectApplications();
  if (!selected?.length) return;
  const existing = new Set((config.routing.applicationRules || []).map((item) => applicationPathKey(item.path)));
  const files = new Map(fileApplicationCandidates.map((item) => [applicationPathKey(item.path), item]));
  for (const application of selected) {
    const key = applicationPathKey(application.path);
    files.set(key, { ...application, source: 'file' });
    if (!existing.has(key)) selectedApplicationPaths.add(key);
  }
  fileApplicationCandidates = [...files.values()];
  renderApplicationPicker();
}));
$('addSelectedApplications').addEventListener('click', (event) => {
  event.preventDefault();
  const candidates = new Map([...fileApplicationCandidates, ...runningApplicationCandidates, ...installedApplicationCandidates]
    .map((item) => [applicationPathKey(item.path), item]));
  const existing = new Set((config.routing.applicationRules || []).map((item) => applicationPathKey(item.path)));
  let added = 0;
  for (const key of selectedApplicationPaths) {
    const application = candidates.get(key);
    if (!application || existing.has(key)) continue;
    config.routing.applicationRules.push({
      id: crypto.randomUUID(), name: application.name, path: application.path,
      action: 'proxy', enabled: true
    });
    existing.add(key); added += 1;
  }
  if (!added) return;
  $('applicationPickerDialog').close();
  renderApplicationRules(); renderSummary(); setRoutingDirty(true);
  toast(added === 1 ? 'Приложение добавлено' : `Добавлено приложений: ${added}`);
});
$('saveRouting').addEventListener('click', () => guarded(async () => {
  const button = $('saveRouting');
  const candidate = structuredClone(config);
  candidate.routing.activeTunnelId = $('activeTunnel').value || null;
  candidate.routing.updateInterval = $('updateInterval').value;
  candidate.routing.listenPort = Number($('listenPort').value);
  candidate.routing.trafficMode = $('trafficMode').value;
  candidate.routing.enableSystemProxy = candidate.routing.trafficMode === 'system-proxy';
  candidate.routing.strictRoute = $('strictRoute').checked;
  candidate.routing.enableDiagnostics = $('enableDiagnostics').checked;
  candidate.routing.launchAtLogin = $('launchAtLogin').checked;
  candidate.routing.startOnLaunch = $('startOnLaunch').checked;
  candidate.routing.failoverEnabled = $('failoverEnabled').checked;
  candidate.routing.failoverInterval = $('failoverInterval').value;
  candidate.routing.failoverTolerance = Number($('failoverTolerance').value);
  const checked = new Set([...document.querySelectorAll('.auto-member:checked')].map(input => input.value));
  candidate.routing.failoverTunnelIds = config.tunnels.map(item => item.id).filter(id => checked.has(id));
  if (candidate.routing.failoverEnabled && candidate.routing.failoverTunnelIds.length < 2) {
    showRoutingSection('failover');
    throw new Error('Для автоматического переключения выберите минимум два подключения.');
  }
  candidate.routing.testUrl = $('testUrl').value;
  candidate.routing.dnsResolverEnabled = $('dnsResolverEnabled').checked;
  candidate.routing.dnsProtocol = $('dnsProtocol').value;
  candidate.routing.dnsServer = $('dnsServer').value.trim();
  candidate.routing.dnsBootstrapServers = $('dnsBootstrap').value.split(/[\s,]+/).filter(Boolean);
  candidate.routing.dnsPath = $('dnsPath').value.trim();
  candidate.routing.dnsTtl = Number($('dnsTtl').value);
  applyingRules = running;
  button.disabled = true;
  button.textContent = applyingRules ? 'Применяем правила…' : 'Сохраняем…';
  if (applyingRules) setConnecting(true);
  try {
    const result = await window.obhod.applyProfile(candidate);
    config = result.profile;
    running = result.status.running;
    displayBackend(result.status);
    serviceStartedAt = result.status.startedAt || null;
    ruleStatus = result.status.ruleStatus || null;
    renderAll();
    setRoutingDirty(false);
    toast(result.status.native?.pending ? 'Изменения ожидают перезапуска. Выключите и снова включите сервис.'
      : result.restarted || running && backend === 'native' ? 'Настройки применены' : 'Настройки сохранены');
    if (onboardingWaitingForRules) {
      onboardingWaitingForRules = false;
      showOnboardingStep(3);
    }
  } catch (error) {
    const actual = await window.obhod.status().catch(() => null);
    if (actual) { displayBackend(actual); setRunning(actual.running); }
    throw error;
  } finally {
    applyingRules = false;
    setConnecting(false);
    button.disabled = !routingSaveDirty;
    button.textContent = 'Сохранить';
  }
}));
$('cancelRouting').addEventListener('click', () => guarded(async () => {
  config = await window.obhod.loadProfile();
  renderAll();
  setRoutingDirty(false);
  toast('Несохранённые изменения отменены');
}));
$('view-settings').addEventListener('input', (event) => {
  if (event.target.closest('#settings-failover') || !event.target.closest('#settings-tunnels, #settings-backup, #settings-app, #settings-core')) setRoutingDirty(true);
});
$('view-settings').addEventListener('change', (event) => {
  if (event.target.closest('#settings-failover') || !event.target.closest('#settings-tunnels, #settings-backup, #settings-app, #settings-core')) setRoutingDirty(true);
});
$('enableDiagnostics').addEventListener('change', () => guarded(async () => {
  const profile = await window.obhod.loadProfile();
  profile.routing.enableDiagnostics = $('enableDiagnostics').checked;
  const saved = await window.obhod.saveProfile(profile);
  config.routing.enableDiagnostics = saved.routing.enableDiagnostics;
  config.profileRevision = saved.profileRevision;
  $('diagnosticsNotice').textContent = saved.routing.enableDiagnostics
    ? 'Подробная запись включена: журнал содержит события подключений и работы правил.'
    : 'Подробная запись выключена — отображаются только основные события и ошибки.';
  toast('Настройка журнала сохранена');
}));
$('trafficMode').addEventListener('change', renderTrafficMode);
$('dnsResolverEnabled').addEventListener('change', renderDnsResolverState);
$('dnsPreset').addEventListener('change', applyDnsPreset);
$('dnsProtocol').addEventListener('change', () => {
  if ($('dnsPreset').value !== 'custom') applyDnsPreset(); else renderDnsResolverState();
});
for (const id of ['dnsServer', 'dnsBootstrap', 'dnsPath']) {
  $(id).addEventListener('input', () => {
    $('dnsPreset').value = 'custom';
    $('dnsTestResult').textContent = 'Настройки изменены — можно проверить задержку';
    $('dnsTestResult').className = 'dns-test-result';
  });
}
$('testDns').addEventListener('click', async () => {
  const button = $('testDns');
  const resultBox = $('dnsTestResult');
  button.disabled = true;
  button.textContent = 'Проверяем…';
  resultBox.className = 'dns-test-result pending';
  resultBox.textContent = 'Отправляем тестовый DNS-запрос…';
  try {
    const result = await window.obhod.testDns({
      protocol: $('dnsProtocol').value,
      server: $('dnsServer').value.trim(),
      bootstrapServers: $('dnsBootstrap').value.trim(),
      path: $('dnsPath').value.trim()
    });
    resultBox.className = 'dns-test-result success';
    resultBox.textContent = `${result.latency} мс · ответ от ${result.address}`;
  } catch (error) {
    resultBox.className = 'dns-test-result error';
    resultBox.textContent = error.message;
    log(`Проверка DNS: ${error.message}`, 'error');
  } finally {
    button.disabled = !$('dnsResolverEnabled').checked;
    button.textContent = 'Проверить задержку';
  }
});
$('listenPort').addEventListener('input', renderTrafficMode);
$('addLocalList').addEventListener('click', () => openLocalDialog());
$('addRemoteList').addEventListener('click', () => openRemoteDialog());
$('saveLocalList').addEventListener('click', (event) => {
  event.preventDefault();
  if (!$('localListName').reportValidity() || !updateDomainPreview()) return;
  const id = $('localListId').value || crypto.randomUUID();
  const value = { id, name: $('localListName').value, enabled: true, domains: normalizeDomains($('localDomains').value), cidrs: splitValues($('localCidrs').value) };
  const index = config.routing.localLists.findIndex((item) => item.id === id); if (index >= 0) value.enabled = config.routing.localLists[index].enabled;
  if (index >= 0) config.routing.localLists[index] = value; else config.routing.localLists.push(value);
  $('localDialog').close(); renderLists(); renderSummary(); setRoutingDirty(true);
});
$('saveRemoteList').addEventListener('click', (event) => {
  event.preventDefault();
  const id = $('remoteListId').value || crypto.randomUUID();
  const value = { id, name: $('remoteListName').value, enabled: true, url: $('remoteListUrl').value, kind: $('remoteListKind').value };
  const index = config.routing.remoteLists.findIndex((item) => item.id === id); if (index >= 0) value.enabled = config.routing.remoteLists[index].enabled;
  if (index >= 0) config.routing.remoteLists[index] = value; else config.routing.remoteLists.push(value);
  $('remoteDialog').close(); renderLists(); renderSummary(); setRoutingDirty(true);
});
$('powerButton').addEventListener('click', () => guarded(async () => {
  $('powerButton').disabled = true;
  $('homeIssue').hidden = true;
  const starting = !running;
  if (starting) setConnecting(true);
  try {
    const status = running ? await window.obhod.stop() : await window.obhod.start(config);
    displayBackend(status);
    if (status.backend === 'native' && status.running) config = await window.obhod.loadProfile();
    serviceStartedAt = status.startedAt || null;
    ruleStatus = status.ruleStatus || null;
    setRunning(status.running);
    renderSummary();
    renderSubscription(await window.obhod.subscriptionStatus());
  } catch (error) {
    $('homeIssue').hidden = false;
    $('homeIssue').querySelector('span').textContent = cleanErrorMessage(error);
    throw error;
  }
  finally { setConnecting(false); $('powerButton').disabled = false; }
}));

window.obhod.onEngineEvent((event) => {
  log(event.message, event.type);
  if (event.type === 'log') return;
  if (backend === 'native') {
    guarded(async () => {
      const status = await window.obhod.status();
      if (event.profileChanged && !routingSaveDirty) { config = await window.obhod.loadProfile(); renderAll(); }
      serviceStartedAt = status.startedAt || null;
      ruleStatus = status.ruleStatus || null;
      displayBackend(status); setRunning(status.running); renderSummary();
    });
    return;
  }
  if (event.type === 'status' && /Прокси запущен|TUN-режим запущен/i.test(event.message)) {
    guarded(async () => {
      const status = await window.obhod.status();
      serviceStartedAt = status.startedAt || null;
      ruleStatus = status.ruleStatus || null;
      setRunning(status.running);
      renderSummary();
    });
  }
  if (event.type === 'status' && /останов|выключен/i.test(event.message) && !applyingRules) {
    setRunning(false);
    guarded(async () => renderSubscription(await window.obhod.subscriptionStatus()));
  }
});

function showOnboardingStep(step) {
  onboardingActive = true;
  onboardingStep = step;
  const titles = { 1: 'Добавьте подключение', 2: 'Выберите правила', 3: 'Проверьте подключение' };
  $('onboardingTitle').textContent = titles[step];
  $('onboardingProgress').textContent = `Шаг ${step} из 3`;
  document.querySelectorAll('[data-onboarding-page]').forEach((page) => { page.hidden = Number(page.dataset.onboardingPage) !== step; });
  document.querySelectorAll('[data-onboarding-marker]').forEach((marker) => {
    const value = Number(marker.dataset.onboardingMarker);
    marker.setAttribute('aria-current', value === step ? 'step' : 'false');
    marker.classList.toggle('active', value === step);
    marker.classList.toggle('complete', value < step);
  });
  if (step === 3) {
    const servers = config.tunnels.filter(t => !config.routing.failoverEnabled || config.routing.failoverTunnelIds.includes(t.id));
    $('onboardingServer').replaceChildren(...servers.map(t => new Option(t.name, t.id)));
    const preferred = editingTunnelId || config.routing.activeTunnelId;
    if (servers.some(t => t.id === preferred)) $('onboardingServer').value = preferred;
    resetOnboardingTest();
  }
  if (step === 2) {
    const names = config.routing.presetIds.map((id) => presetCatalog[id]).filter(Boolean);
    $('onboardingPresetSummary').textContent = names.length ? names.join(' · ') : 'Готовые пресеты не выбраны.';
  }
  if (step === 1) {
    const tunnel = activeTunnel() || config.tunnels[0];
    $('onboardingUseExisting').hidden = !tunnel;
    if (tunnel) $('onboardingUseExisting').textContent = `Использовать «${tunnel.name}»`;
  }
  if (!$('onboardingDialog').open) $('onboardingDialog').showModal();
}

function setOnboardingReady(ready) {
  $('onboardingTest').className = ready ? 'secondary' : 'primary';
  $('onboardingStart').disabled = !ready;
  $('onboardingStart').textContent = running ? 'Готово' : 'Включить сервис';
}

function resetOnboardingTest() {
  $('onboardingRetry').hidden = true;
  setOnboardingReady(false);
  $('onboardingTestResult').className = 'test-result';
  $('onboardingTestResult').textContent = 'Сначала проверьте доступ к сайтам через выбранный сервер.';
}

$('onboardingServer').addEventListener('change', resetOnboardingTest);
$('onboardingRetry').addEventListener('click', () => showOnboardingStep(1));

function restartOnboarding() {
  $('onboardingStart').disabled = true;
  $('onboardingTestResult').className = 'test-result';
  $('onboardingTestResult').textContent = 'Подключение ещё не проверено.';
  showOnboardingStep(1);
}

async function completeOnboarding() {
  config.routing.onboardingCompleted = true;
  config = await window.obhod.saveProfile(config);
  onboardingActive = false;
  $('onboardingDialog').close();
}

function openOnboardingImport(action) {
  if (action === 'file') $('tunnelFile').click();
  if (action === 'link') { $('onboardingDialog').close(); $('importProxy').click(); }
  if (action === 'manual') { $('onboardingDialog').close(); showView('settings'); showSettingsPane('tunnels'); openServerSheet(null); }
}

$('onboardingImportFile').addEventListener('click', () => openOnboardingImport('file'));
$('onboardingImportLink').addEventListener('click', () => openOnboardingImport('link'));
$('onboardingManual').addEventListener('click', () => openOnboardingImport('manual'));
$('onboardingUseExisting').addEventListener('click', () => showOnboardingStep(2));
$('onboardingUsePresets').addEventListener('click', () => showOnboardingStep(3));
$('onboardingChoosePresets').addEventListener('click', () => {
  onboardingWaitingForRules = true;
  $('onboardingDialog').close();
  showView('settings'); showSettingsPane('routing');
  showRuleList('routing-presets');
  setRoutingDirty(true);
});
$('onboardingTest').addEventListener('click', () => guarded(async () => {
  const tunnel = config.tunnels.find(item => item.id === $('onboardingServer').value);
  if (!tunnel) return showOnboardingStep(1);
  resetOnboardingTest();
  $('onboardingServer').disabled = true;
  const button = $('onboardingTest');
  button.disabled = true; button.textContent = 'Проверяем…';
  $('onboardingTestResult').className = 'test-result pending';
  $('onboardingTestResult').textContent = 'Проверяем защищённое соединение…';
  try {
    const result = await window.obhod.testTunnel(tunnel);
    if (tunnel.id !== $('onboardingServer').value || !config.tunnels.some(item => item.id === tunnel.id)) return;
    $('onboardingTestResult').className = 'test-result success';
    $('onboardingTestResult').textContent = `${result.message} ${result.latency} мс`;
    setOnboardingReady(true);
  } catch (error) {
    $('onboardingTestResult').className = 'test-result error';
    $('onboardingTestResult').textContent = cleanErrorMessage(error) + ($('onboardingServer').options.length > 1
      ? ' Выберите другой сервер выше и повторите проверку.'
      : ' Проверьте интернет или запросите у провайдера новую ссылку.');
    $('onboardingRetry').hidden = false;
    throw error;
  } finally {
    $('onboardingServer').disabled = false;
    button.disabled = false; button.textContent = 'Проверить подключение';
  }
}));
$('onboardingStart').addEventListener('click', () => guarded(async () => {
  if (!running && !config.routing.failoverEnabled) config.routing.activeTunnelId = $('onboardingServer').value;
  await completeOnboarding();
  renderAll();
  showFirstServer();
  if (!running) $('powerButton').click();
}));
$('onboardingDialog').addEventListener('cancel', () => { onboardingActive = false; });
$('onboardingSkip').addEventListener('click', () => guarded(() => completeOnboarding()));
$('openOnboarding').addEventListener('click', restartOnboarding);

window.obhod.onUpdateEvent((event) => {
  renderUpdateState(event);
  if (event.type === 'error') toast(event.message, true);
});

$('openUpdate').addEventListener('click', () => {
  showView('settings');
  showSettingsPane('app');
});

$('dismissUpdate').addEventListener('click', () => guarded(async () => {
  if (!updaterState.version) return;
  config.routing.dismissedUpdateVersion = updaterState.version;
  config = await window.obhod.saveProfile(config);
  renderUpdateState();
}));

$('checkUpdates').addEventListener('click', () => guarded(async () => {
  $('checkUpdates').disabled = true;
  $('updateStatus').textContent = 'Проверяем обновления…';
  const result = await window.obhod.checkForUpdates();
  if (!result?.supported) {
    $('updateStatus').textContent = result?.message || 'Проверка доступна в установленной версии приложения.';
    $('checkUpdates').disabled = false;
  }
}));

$('downloadUpdate').addEventListener('click', () => guarded(async () => {
  $('downloadUpdate').disabled = true;
  $('updateStatus').textContent = 'Начинаем загрузку обновления…';
  await window.obhod.downloadUpdate();
}));

$('installUpdate').addEventListener('click', () => guarded(async () => {
  $('installUpdate').disabled = true;
  $('updateStatus').textContent = 'Останавливаем соединение и устанавливаем обновление…';
  await window.obhod.installUpdate();
}));

$('autoCheckUpdates').addEventListener('change', () => guarded(async () => {
  config.routing.autoCheckUpdates = $('autoCheckUpdates').checked;
  config = await window.obhod.saveProfile(config);
  toast(config.routing.autoCheckUpdates ? 'Автоматическая проверка включена' : 'Автоматическая проверка выключена');
  if (config.routing.autoCheckUpdates) await window.obhod.checkForUpdates();
}));

guarded(async () => {
  const [loadedConfig, loadedCatalog, version, loadedUpdateState, loadedSubscription] = await Promise.all([
    window.obhod.loadProfile(), window.obhod.presets(), window.obhod.appVersion(), window.obhod.updateStatus(),
    window.obhod.subscriptionStatus()
  ]);
  config = loadedConfig;
  presetCatalog = loadedCatalog;
  $('appVersion').textContent = `v${version}`;
  $('autoCheckUpdates').checked = config.routing.autoCheckUpdates !== false;
  renderUpdateState(loadedUpdateState);
  await updateSubscriptionView(loadedSubscription);
  const status = await window.obhod.status();
  running = status.running;
  serviceStartedAt = status.startedAt || null;
  ruleStatus = status.ruleStatus || null;
  engineVersion = status.engineVersion || await window.obhod.engineVersion().catch(() => engineVersion);
  displayBackend(status);
  renderAll(); setRoutingDirty(false); showFirstServer();
  paintDashboard();
});

document.addEventListener('visibilitychange', updateRuntimeStats);
$('nativeDiagnostics').addEventListener('toggle', () => guarded(async () => {
  if (!$('nativeDiagnostics').open || backend !== 'native' || !running) return;
  const session = diagnosticSession;
  const status = await window.obhod.status();
  if (session === diagnosticSession && status.backend === backend) displayBackend(status);
}));
