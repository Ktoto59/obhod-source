// Static desktop navigation and artwork. All profile-dependent controls live in renderer.js.
(() => {
  const overlay = navigator.windowControlsOverlay;
  if (overlay) {
    const syncOverlay = () => document.documentElement.classList.toggle('window-overlay', overlay.visible);
    overlay.addEventListener('geometrychange', syncOverlay);
    syncOverlay();
  }
  const symbols = {
    home: 'M3 10 12 3l9 7v10H3z M9 20v-7h6v7',
    servers: 'M4 3h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM3 14h18v7H3z M7 6.5h.5M7 17.5h.5M14 6.5h3M14 17.5h3',
    rules: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    settings: 'M3 6h4m5 0h9M3 18h9m5 0h4M7 6a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M12 18a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0',
    help: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M9 9a3 3 0 1 1 4 2.8q-1 .4-1 2M12 17h.01'
  };
  const nav = document.querySelector('.sidebar nav');
  const tabs = [['home','Главная'],['servers','Подключения'],['rules','Правила'],['settings','Настройки'],['help','Помощь']];
  [...nav.children].forEach((button, i) => {
    const [symbol, label] = tabs[i];
    button.innerHTML = '<span data-symbol="' + symbol + '"></span>' + label;
  });
  for (const el of document.querySelectorAll('[data-symbol]')) {
    el.innerHTML = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' + symbols[el.dataset.symbol] + '"/></svg>';
  }
})();
