// SPDX-License-Identifier: Apache-2.0
import { readfile, access } from 'fs';
let work = ARGV[0], settings = json(readfile('/etc/obhod/settings.json') || '{}');
let running = access('/var/run/obhod/ready');
let native = settings.backend == 'native';
if (native && running && settings.nativePending)
    settings = json(readfile('/etc/obhod/native-confirmed.json') || '{}');
let firewall = native ? 'obhod_native' : 'sing-box';
let telemetry = json(readfile(work + '/route') || '{}');
let route = native ? telemetry : (telemetry.route || {});
let devices = settings.options?.interfaces || ['br-lan'];
let missing = filter(devices, name => !access('/sys/class/net/' + name));
let intercept = !!running && !!access('/sys/class/net/obhod-tun') && !!access(work + '/firewall-ok');
let age = time() - (route.checkedAt || 0);
let measured = !!running && route.delay > 0 && age >= -5;
let passive = route.passiveGroup === true;
let routeOk = passive ? (measured && age <= (route.maxAge || 0) + 30 &&
    (route.failedAt || 0) <= route.checkedAt ? true : null)
    : measured && (route.probeOk || (route.diagnostic && route.ok)) && age < 90;
let routeMessage = routeOk ? route.name + ' · ' + route.delay + ' мс' + (passive ? ' · последний замер автовыбора' : '')
    : passive ? 'Ожидаем свежий замер автовыбора. Диагностика оставляет выбор маршрута ядру.'
    : 'Не удалось выполнить HTTPS-запрос через выбранный сервер.';
let checks = [
    { name: 'Конфигурация', ok: access(work + '/config-ok'), message: access(work + '/config-ok') ? 'Ядро принимает сохранённые настройки.' : (trim(readfile(work + '/config-error') || '') || 'Проверка конфигурации не завершилась.') },
    { name: 'Служба', ok: running, message: running ? 'Служба запущена и готова.' : 'Обход выключен. Включите его для проверки маршрута.' },
    { name: 'LAN-интерфейсы', ok: !length(missing), message: length(missing) ? 'Не найдены: ' + join(', ', missing) : 'Найдены: ' + join(', ', devices) },
    { name: 'Перехват трафика', ok: intercept, message: intercept ? 'TUN-интерфейс и таблица ' + firewall + ' в nftables найдены.' : 'Требуются работающий TUN и таблица ' + firewall + ' в nftables.' },
    { name: 'DNS роутера', ok: running && access(work + '/dns-ok'), message: access(work + '/dns-ok') ? 'Получен DNS-ответ через локальный dnsmasq.' : 'Нет DNS-ответа. Проверьте настройки DNS и доступ в интернет.' },
    { name: native ? 'Проверка через выбранное подключение' : 'HTTPS через подключение', ok: routeOk, message: routeMessage }
];
push(checks, {
    name: 'FakeIP через DNS роутера', ok: running && access(work + '/fakeip-ok'),
    message: access(work + '/fakeip-ok') ? 'dnsmasq передаёт служебные адреса. База FakeIP сохраняется при перезагрузке роутера.' : 'Нет служебного адреса. Проверьте управление dnsmasq и сохранённую конфигурацию.'
});
if (settings.profile?.routing?.dnsResolverEnabled) push(checks, {
    name: 'Проверка DNS перед FakeIP', ok: running && access(work + '/dns-filter-ok'),
    message: access(work + '/dns-filter-ok') ? 'Локальные обработчики проверки DNS запущены.' : 'Проверка выбранных доменов недоступна. Проверьте службу и компонент DNS.'
});
printf('%J\n', { checkedAt: time(), checks, note: 'На клиентском устройстве шлюз и DNS должны указывать на этот роутер. Проверка на роутере не проверяет настройки ПК или телефона.' });
