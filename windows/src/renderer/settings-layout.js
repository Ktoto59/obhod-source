// Assemble existing forms into sections without duplicating fields or their state.
(() => {
  const $ = (id) => document.getElementById(id);
  const nav = document.querySelector('.sidebar nav');
  nav.innerHTML = `
    <button class="nav-item active" data-view="home"><span>●</span>Главная</button>
    <button class="nav-item" data-view="settings" data-pane="tunnels"><span>↗</span>Подключения</button>
    <button class="nav-item" data-view="settings" data-pane="routing"><span>☷</span>Сайты и приложения</button>
    <button class="nav-item" data-view="settings" data-pane="general"><span>⚙</span>Настройки</button>
    <button class="nav-item" data-view="help"><span>?</span>Помощь</button>`;
  document.querySelector('.brand small').textContent = 'Выборочное подключение';
  document.querySelector('#view-settings > header').remove();
  const tabs = document.querySelector('.settings-tabs');
  tabs.hidden = true;
  tabs.innerHTML = [ ['general', 'Основные'], ['network', 'Сеть'], ['dns', 'DNS'], ['core', 'Ядро'], ['backup', 'Перенос настроек'], ['app', 'Обновления'] ]
    .map(([id, title]) => `<button class="settings-tab" data-settings-pane="${id}">${title}</button>`).join('');
  const pane = (id, title, description) => {
    const element = document.createElement('div');
    element.className = 'settings-pane'; element.id = `settings-${id}`;
    element.innerHTML = `<header><div><h1>${title}</h1><p>${description}</p></div></header>`;
    $('view-settings').append(element);
    return element;
  };
  const general = pane('general', 'Основные настройки', 'Запуск приложения и поведение подключения');
  const dns = pane('dns', 'DNS', 'Выберите, кто будет находить адреса сайтов для вашего подключения');
  const core = pane('core', 'Сетевое ядро', 'Выбор сохраняется автоматически. Ваши подключения и правила останутся на месте.');
  core.insertAdjacentHTML('beforeend', `<section class="panel" id="backendPanel">
    <div class="backend-fields">
      <label>Использовать<select id="backendChoice" aria-describedby="backendHint" disabled>
        <option value="unknown" hidden disabled>Выберите ядро</option>
        <option value="native">Obhod Native · по умолчанию</option>
        <option value="sing-box">sing-box</option>
      </select></label>
      <label id="nativeFlavorField" hidden>Набор протоколов<select id="nativeFlavor" aria-describedby="backendHint" disabled>
        <option value="full">Все протоколы · полное ядро</option>
        <option value="proxy">Прокси · облегчённое ядро</option>
      </select></label>
    </div>
    <p id="backendHint" role="status">Проверяем доступные ядра…</p>
  </section>
  <section id="nativeDetails" class="panel" hidden>
    <div class="core-heading"><h2>Obhod Native</h2><span id="nativeState"></span></div>
    <p id="nativeStatus" role="status"></p>
    <details id="nativeDiagnostics" hidden><summary>Сведения о применении настроек</summary><p id="nativeRevisions"></p></details>
    <p>Для перехвата трафика через TUN нужны права администратора. Системный прокси действует только в поддерживающих его программах и не перехватывает UDP.</p>
    <button id="nativeRollback" class="secondary" hidden>Вернуть предыдущие настройки</button>
  </section>`);
  core.insertAdjacentHTML('beforeend', '<section class="panel"><h2 id="coreSource">Встроенное ядро</h2><p id="coreVersion" role="status"></p><p>Для обычной работы оставьте встроенную версию. Другую сборку можно выбрать на время работы приложения. Перед сменой отключите сервис.</p><div class="header-actions"><button class="secondary" id="pickCore">Выбрать sing-box.exe</button><button class="secondary" id="resetCore" hidden>Вернуть встроенное</button></div></section>');
  const network = pane('network', 'Настройки сети', 'Меняйте эти параметры, только если стандартное подключение не подходит');
  pane('backup', 'Перенос настроек', 'Сохраните копию или перенесите Обход на другой компьютер');
  const servicePanel = document.querySelector('[data-routing-section="service"] .panel');
  general.append(servicePanel);
  servicePanel.querySelector('h2').textContent = 'Запуск приложения';
  const startupGrid = servicePanel.querySelector('.form-grid');
  const networkBasics = document.createElement('section'); networkBasics.className = 'panel';
  networkBasics.innerHTML = '<h2>Способ подключения</h2><div class="form-grid routing-grid"></div>';
  network.append(networkBasics);
  const networkGrid = networkBasics.querySelector('.form-grid');
  ['trafficMode', 'listenPort', 'strictRoute'].forEach((id) => networkGrid.append($(id).closest('label')));
  // List refresh belongs with rules, verbose logging belongs with support.
  const refresh = $('updateInterval').closest('label');
  document.querySelector('[data-routing-section="lists"]').append(refresh);
  const auto = document.querySelector('.failover-panel');
  auto.id = 'settings-failover';
  document.querySelector('.tunnel-layout').before(auto);
  auto.querySelector('.panel-title').remove();
  const toggle = $('failoverEnabled').closest('label');
  toggle.querySelector('b').textContent = 'Автовыбор сервера';
  $('failoverEnabled').setAttribute('role', 'switch');
  auto.prepend(toggle);
  const group = auto.querySelector('.form-grid');
  auto.append(auto.querySelector('.failover-group-actions'));
  dns.append(document.querySelector('.dns-resolver-panel'));
  const lists = document.querySelector('[data-routing-section="lists"]');
  lists.className = 'site-lists'; lists.hidden = true;
  $('settings-routing').append(lists);
  const policy = document.querySelector('.failure-policy');
  const help = document.createElement('section'); help.className = 'view'; help.id = 'view-help';
  help.innerHTML = `<header><div><h1>Помощь</h1><p>Начало работы и решение проблем</p></div></header>
    <section class="panel"><h2>Как начать пользоваться Обходом</h2><div id="helpGuide"></div></section>
    <section class="panel"><h2>Нужна проверка подключения?</h2><p>Проверьте подключение на странице «Подключения». Если проблема повторяется, откройте журнал и сохраните отчёт для поддержки.</p><button id="openJournal" class="secondary">Открыть журнал</button><div id="helpLogSettings"></div></section>`;
  document.querySelector('main').append(help);
  $('helpGuide').append(document.querySelector('.quick-help-steps'));
  $('helpGuide').querySelectorAll('li')[2].querySelector('p').textContent = 'Откройте «Правила». Выберите сервисы из готовых наборов или нажмите «Добавить сайт» в разделе «Свои сайты». Можно вставить адрес страницы целиком. Нажмите «Сохранить», чтобы применить выбор.';
  $('addLocalList').textContent = '+ Добавить сайт';
  $('helpLogSettings').append($('enableDiagnostics').closest('label'));
  help.append(document.querySelector('.setup-guide-panel'));
  help.append(policy);
  $('quickHelpDialog').remove();
  document.querySelector('.routing-tools').remove();
  const saveBar = document.querySelector('.routing-save-bar'); saveBar.hidden = true; $('view-settings').append(saveBar);
  // Advanced DNS and probe details stay available behind a deliberate expansion.
  const details = (parent, title, ids) => {
    const section = document.createElement('details'); section.className = 'advanced-fields';
    section.innerHTML = `<summary>${title}</summary><div class="form-grid routing-grid"></div>`;
    ids.forEach((id) => section.lastChild.append($(id).closest('label')));
    parent.append(section);
  };
  details(document.querySelector('.dns-resolver-panel'), 'Дополнительные параметры DNS', ['dnsProtocol', 'dnsServer', 'dnsBootstrap', 'dnsPath', 'dnsTtl']);
  details(auto, 'Настройки проверок', ['failoverInterval', 'failoverTolerance', 'testUrl']);
  group.remove();
  const actions = $('serverActions');
  actions.append($('testTunnel'));
  actions.after($('tunnelTestResult'));
  const fields = document.createElement('details');
  fields.id = 'serverDetails';
  fields.innerHTML = '<summary>Параметры подключения</summary>';
  $('tunnelEditorFields').before(fields);
  fields.append($('tunnelEditorFields'), document.querySelector('.tunnel-actions'));
  document.querySelector('.routing-presets h2').textContent = 'Популярные сайты и сервисы';
  document.querySelector('.application-rules-panel h2').textContent = 'Правила для программ';
  document.querySelector('.application-rules-panel .panel-title p:last-child').textContent = 'Выберите программы, которые должны подключаться через Обход';
  document.querySelector('#settings-routing h1').textContent = 'Сайты и приложения';
  document.querySelector('#settings-tunnels h1').textContent = 'Подключения';
  document.querySelector('#settings-app h1').textContent = 'Обновления';
  $('settings-routing').insertBefore(document.querySelector('.routing-presets'), document.querySelector('.application-rules-panel'));
})();
