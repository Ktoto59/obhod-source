# Совместимость Native Core

## Объединённая версия 0.1.2

База клиентов `9634bfe`, ядро `9d21f17`, проверка обеих сборок `4674859`. См. [выбор, возврат и проверку](INTEGRATION.md).
Физический AX3000T на 25.12.5 с Native full, предварительная проверка профиля,
выбор ядра, перехват трафика, DNS и HTTPS из LAN прошли проверку. Перезагрузка
этого устройства и физический mipsel_24kc остаются NOT_RUN. Windows amd64 прошла
проверку выбора full и proxy, включая перезапуск процесса, ошибочную подписку и возврат
на sing-box. Изменения WinINet проверены с подменой. Физический Wintun остаётся NOT_RUN.
SRS дополнен условием сети, порта и диапазона портов для CIDR назначения.

В версиях OpenWrt 24.10.4 и 25.12.6 прошли испытания с двумя загрузками
и переходом обратно на sing-box. Для обоих выпусков проверены x86_64 full,
arm64 full и mipsel_24kc router. Повторный запуск WAN, firewall и аварийное
завершение проверялись только на изолированных гостевых системах.

## Исходный эксперимент 0.1.0

Матрица по рабочей копии b104edd с локальными изменениями. Обозначения W — реальная Windows amd64, L — Linux amd64 в WSL, R — целевые сборки для OpenWrt arm64 и mipsle softfloat. X означает стенд OpenWrt x86_64. Где указан X, дополнительно см. [отчёт конкретных VM](RESULTS.md) с версиями, архитектурами и хешами. Первоначальная проверка в chroot X, запуск ELF под QEMU user, полная гостевая ОС и физический роутер — разные уровни проверки. Для обоих физических роутеров сетевые испытания имеют статус NOT_RUN.

Для переноса проверки на выделенное устройство есть [автономный сценарий](REPRODUCE.md#автономная-проверка-на-выделенном-роутере). Он проверяет доставку через два выхода, отказ и откат через локальный IPC. Сетевая интеграция с TUN и LuCI измеряется отдельно.

### Покрытие в виртуальных машинах

В каждом сочетании установлены штатный клиент с экспериментальным переключателем, LuCI и один пакет Native. Проверки выполнялись отдельно для router и full. Указанные результаты относятся к настоящему ядру ОС в VM. В ARM64 использовали `aarch64_generic`, в MIPSLE — `mipsel_24kc`.

| OpenWrt | x86_64 KVM | ARM64 virt | MIPSLE Malta |
|---|---|---|---|
| 24.10.4 · IPK | PASS оба профиля | PASS оба профиля | PASS оба профиля |
| 25.12.6 · APK | PASS оба профиля | PASS оба профиля | PASS оба профиля |
| Ответ синхронного stop после SIGKILL | PASS | FAIL router 24.10.4 и full 25.12.6, остальные PASS | PASS |
| Фактическая остановка и восстановление ресурсов | PASS | PASS | PASS |
| Автономный тест и 49 проверок обмена, router 25.12.6 | PASS | PASS | PASS |

Первые две строки объединяют сохранение через LuCI, проверку выходов A и B, отказ подписки, обновление в фоне, прежний PID и TUN, контрольную сумму загрузок, независимое восстановление правил после restart и reload fw4, смену WAN, загрузку ОС и возврат на штатное ядро. При потере синхронного ответа `ubus` состояние сверяли без повтора команды. [Данные каждого прогона](RESULTS.md#как-проверяли-openwrt) отделены от испытаний в chroot и эмуляции одного процесса.

## Сборки

| Профиль | Теги и добавленные возможности | Где используется |
|---|---|---|
| minimal | Без дополнительных тегов. Direct, Block, SOCKS5, HTTP(S), Shadowsocks, Trojan, VLESS, Vision со стандартным TLS, AnyTLS, System, DNS, группы и списки | Отдельный бинарник W/L/R. В TLS-профиле UI по умолчанию часто стоит fingerprint Chrome, такой профиль требует standard или выше |
| standard | `with_utls`. Добавляет отпечатки TLS и REALITY | Отдельный бинарник W/L/R |
| router | `with_utls,with_quic`. Дополнительно Hysteria2 и TUIC. Только System для TUN | Отдельный бинарник W/L/R, IPK и APK для R/X |
| full | `with_utls,with_gvisor,with_quic,with_wireguard,with_awg`. Дополнительно mixed, gVisor, WireGuard и AmneziaWG | Отдельный бинарник W/L/R, portable W, IPK и APK для R/X |

Установочный пакет Native и клиент OpenWrt разделены. Для 24.10 выпускается IPK, для 25.12 APK. Цели `aarch64_cortex-a53` и `mipsel_24kc` дополнены испытательными `x86_64` и `aarch64_generic`. Два пакета ARM содержат побайтово одинаковый ELF для linux/arm64. Физическую плату AX3000T не эмулировали. Гость QEMU virt использует CPU Cortex-A53 и образ armsr, гость Malta использует 24Kf и программную арифметику GOMIPS=softfloat. Фактические возможности проверяются командой `capabilities`, ограничение сборки возвращает `unsupported` с путём.

## Сопоставление с профилем

Источники и точки проверки — [схема UI](../../shared/profile.js), [генератор штатного ядра](../../shared/config-generator.js), [проверка до нормализации Windows](../../windows/src/main/native-profile.js), [перевод профиля](../../obhod-core/internal/config/profile.go), [транспортные адаптеры](../../obhod-core/internal/transport), [план](../../obhod-core/internal/core/plan.go), [сценарии](../../obhod-core/scripts). Отметки PASS относятся только к названной среде и варианту. Поддержка импорта не доказывает сетевую совместимость.

| Настройка | Источник | Реализация и платформы | Применение | Проверка |
|---|---|---|---|---|
| Direct TCP, half-close, отмена | shared/config-generator.js | internal/relay W/L/R | поток | PASS P0 Linux, Windows, QEMU arm64 и mipsle |
| Выбор ядра, сохранение, откат | recovery-controller, init.d, apply-candidate | W/R | остановка при смене | PASS W local-proxy и X LuCI с передачей данных после возврата на sing-box |
| SOCKS5, логин и пароль, HTTP(S) CONNECT | validateProxyTunnel, makeProxyOutbound | W/R | замена выхода | PASS W/L с паролем и отказом неверного, SOCKS5 TCP+UDP и HTTP/HTTPS Basic TCP. HTTP UDP запрещён |
| VLESS UUID, flow, TCP, XUDP | shared/profile.js, subscription.js | W/R | замена выхода | PASS P1 W/L с сервером sing-vmess |
| TLS, SNI, fingerprint, REALITY, short ID | makeTls | W/R with_utls для fingerprint/REALITY | замена выхода | PASS P2 W/L, Linux race, с отказом short ID |
| WS, gRPC, HTTP, path и host | makeTransport | W/R | замена выхода | PASS W/L у VLESS и Trojan. Каждый без TLS, с TLS и uTLS Chrome. С Vision либо REALITY разрешён только TCP без транспорта |
| Shadowsocks method/password, Trojan, AnyTLS и idle | makeProxyOutbound | W/R | замена выхода | PASS W/L пять AEAD из UI, Trojan TCP, TLS и uTLS, AnyTLS TLS/uTLS+UOT, ограничения и повторное использование сессий |
| Hysteria2, обфускация и лимит, TUIC UUID, congestion, UDP, 0-RTT | validateProxyTunnel | W/R with_quic | замена пула | PASS W/L Hysteria2 без обфускации и Salamander+лимиты, TUIC cubic, new_reno, bbr × native/quic × опция 0-RTT вкл/выкл. Доказательства использования ранних данных и точности битрейта нет |
| WireGuard, AllowedIPs, MTU, PSK, keepalive, dual, AWG J/S/H/I | makeWireGuardEndpoint, makeAwgEndpoint | with_wireguard + with_gvisor, для AWG также with_awg | новая пара ключей на лету. Для изменения устройства с той же парой нужен рестарт | PASS W/L TCP и UDP v4/v6, отказ при неверном PSK. Отдельно L и QEMU user R с сервером из исходников amnezia-box и сменой пира. Внешний сервер и физические R NOT_RUN |
| ID активного узла, группы, URL, интервал, допуск | routing, subscription-service, subscription.uc | W/R | на лету | PASS одиночный W и X, failover HTTP L, UI W и X, фоновая подписка обоих клиентов |
| Домены, CIDR, частные сети, порядок | generateConfig | W/R | на лету | PASS TCP и UDP W/L, смена CIDR + TUN L |
| Пресеты, remoteLists SRS/JSON, текст на W, updateInterval, detour | rule-set-service, config-generator | W/R | по содержимому | PASS W и X реальные JSON/SRS v3 с заменой и откатом. Подмножество v1–4 домены, suffix, keyword, RE2, CIDR. Остальные поля отклоняются |
| process_path, исключения | applicationRules | W TUN | на лету | PASS определение PID TCP и UDP IPv4 и IPv6 W с реальными сокетами. Маршрутизация через драйвер NOT_RUN |
| DoH, DoT, TTL, bootstrap, прямой и защищённый DNS, пул | shared/dns, openwrt/lib/dns-pool | W/R | на лету | PASS DoH/DoT L через SOCKS5 в сетевом пространстве имён, DNS и FakeIP W/L |
| Разделение UDP/53 по назначению, STUN и WebRTC | core/README.md, правила UDP | W/L/R | новые потоки сразу, для прежнего UDP/53 простой 10 с | PASS udp-lifetime.py W/L, в router-lab.py STUN с одного порта опережает отложенный DNS. Отдельно webrtc-lab.py проверяет сбор ICE в Chromium на LAN через System TUN L |
| FakeIP v4/v6, фильтрация, кеш и dnsmasq | openwrt/lib/config, dns | R | на лету, смена адресов требует рестарта | PASS FakeIP W/L с SIGKILL и сохранением курсора, WAN v4/v6 L. X dnsmasq и восстановление UCI PASS |
| Прокси, listenPort, System, mixed, strictRoute, выбор интерфейса | generateConfig, generateRouterConfig | W/R | рестарт | PASS System, mixed и gVisor в WSL. W system-proxy с имитатором WinINet и DPAPI. Реальный W TUN и реестр NOT_RUN |
| LAN, адресные наборы, DNS hijack, disableQuic, WAN, таблицы | configureKernelRouting, core/ | R | частично на лету | PASS L veth, nft, fw4, WAN, SIGKILL, выключенный IPv6 и UDP/443. X procd, перезагрузка fw4, crashStop. Физические R NOT_RUN |
| Логи, статус, восстановление, сон, вход, обновления | main, RecoveryController, procd | W/R | по типу изменения | PASS W и X остановка, подтверждение pending и SIGKILL. W программный вызов resume и networkChange. Физический сон и смена адаптера W NOT_RUN |
| Смена файла с rename, повтор и пропущенное событие | `run -watch`, каталог манифеста | W fsnotify, L/R inotify и периодическая сверка | на лету после второго стабильного чтения | TestCommittedManifest, TestUnalignedInotify, accept.py, включая MIPS в QEMU user |
| Отзыв ID или немедленный запрет | поля `revoke`, `disabled`, `immediate` схемы Native | W/L/R, низкоуровневый API | завершение затронутых потоков | accept.py, старые выходы A и B, TCP и UDP, счётчики на получателях. Удаление в обычной подписке не равно отзыву |
| Диагностика и конкурирующие писатели | `status`, `apply`, `reload`, CLI клиента, LuCI | W/L/R IPC 1 | последовательная проверка базы и поколения | PASS conflict, rejected, noop и pending в accept.py и сценариях UI. В режиме managed запись напрямую закрыта |

## Уточнения по полям и комбинациям

- Из входного профиля версии 6 выбираются активный ID либо участники выбранной группы. Остальные узлы остаются в исходном профиле. Их соединения не создаются при применении. Неизвестный активный ID отклоняется. Проверка `plan` без ошибок не гарантирует доступность удалённого адреса.
- Обмен с эталоном 1.13.21-obhod.5 проверяет [protocol-lab.py](../../obhod-core/scripts/protocol-lab.py). Имена комбинаций находятся в `cases[].name`. Для WS и HTTP задаются путь и host, для gRPC имя службы. У Trojan используется пароль, у VLESS UUID. В основной матрице для uTLS выбран Chrome. Для VLESS TCP отдельный сценарий `--tls-variants` проверяет Chrome, Firefox, Safari, iOS, Edge, Android, 360 и QQ с Vision и без него. Для REALITY есть тест с Chrome и одноразовой парой. В HTTP-прокси и QUIC отпечаток из профиля не применяется, как в `makeTls`.
- Методы Shadowsocks — `chacha20-ietf-poly1305`, `aes-128-gcm`, `aes-256-gcm`, `2022-blake3-aes-128-gcm` и `2022-blake3-aes-256-gcm`. Другие методы вне матрицы. Серверы TLS в протокольном тесте используют одноразовые сертификаты. В нём не проверяется цепочка доверия публичных центров.
- В Hysteria2 используются пароль, `obfsType`, `obfsPassword`, `upMbps` и `downMbps`. В TUIC проверяются UUID, пароль, `congestionControl`, `udpRelayMode` и `zeroRttHandshake`. Для AnyTLS передаются интервалы, срок простоя и минимальное число свободных сессий. Сценарий проверяет, что после смены пароля старое соединение не возвращается в новый пул.
- Для WG/AWG передаются endpoint, ключи, PSK, адреса, семейство сети, AllowedIPs, keepalive и MTU. Расширения AWG включают Jc/Jmin/Jmax, S1–S4, H1–H4 и I1–I5. Отдельные тесты выполняются в [internal/transport](../../obhod-core/internal/transport), вне выборки из 49 вариантов. Изменение устройства с идентичностью уже используемого пира даёт `restart_required`.
- Входящий SOCKS5 поддерживает TCP и UDP ASSOCIATE. Входящий HTTP принимает CONNECT и запросы с абсолютным URL http. Для обычного HTTP соединение закрывается после ответа. Системный прокси относится к Windows. На OpenWrt applicationRules отклоняется. На Linux строгий маршрут Windows и произвольные исключения `tun.exclude` отклоняются. Для выбора устройства используются интерфейсы LAN и известные адресные наборы. Сопоставление произвольных MAC-адресов отсутствует.
- Изменения `mode`, `listen`, полей `tun`, `dns.listen` и `dns.fakePath` переводят весь кандидат в pending. Сюда попадают интерфейсы, семейства адресов, строгая защита DNS на роутере и изменение владения dnsmasq. Изменения TTL и адресов upstream внутри действующей схемы проходят без остановки. Обычный незашифрованный DNS допускается только на loopback.
