# Сборка и проверка из чистого каталога

Версия 0.1.2-experimental. Не размещайте стенд в пользовательском каталоге настроек. Для опытов нужны только одноразовые данные. В этой инструкции корень содержит `obhod-core/`, `windows/`, `openwrt/` и `package.json`. Каталог результатов `artifacts/native-switch/`. Запуски в обычной Windows используют только loopback, отдельный профиль и тестовые порты. Для сетевых опытов Linux нужен одноразовый стенд с поддержкой network namespaces и TUN. Не запускайте инструкции на рабочем роутере.

## Из поставленных архивов без сети

Linux amd64, Go 1.26.10 в PATH, sh, gzip, tar, coreutils и Python 3.11. Команды выполняются из корня проекта в Linux или WSL. Укажите каталог с выданными пакетами. На стенде root используется только для изоляции. Для сборки с уже отключённой сетью можно убрать `unshare -n`.

```sh
set -eu
pkg=$PWD/artifacts/native-switch/packages
scratch=$(mktemp -d)
cd "$scratch"
tar xzf "$pkg/obhod-core-0.1.2-experimental-source.tar.gz"
tar xzf "$pkg/clients/obhod-clients-0.1.2-experimental-source.tar.gz"
cd obhod-core-0.1.2-experimental
export GOMODCACHE="$scratch/mod" GOCACHE="$scratch/cache" GOPATH="$scratch/gopath"
sha256sum -c SHA256SUMS
unshare -n sh BUILD.sh "$scratch/binaries"
unshare -n sh REBUILD-ADAPTERS.sh
sha256sum -c SHA256SUMS
cd ../obhod-clients-0.1.2-experimental
sha256sum -c CLIENT-SHA256SUMS
git apply -R --check "$pkg/clients/windows.patch"
git apply -R --check "$pkg/clients/openwrt.patch"
cp -R ../obhod-core-0.1.2-experimental/obhod-core .
mkdir -p artifacts/native-switch
cp -R "$scratch/binaries" artifacts/native-switch/final
mkdir -p artifacts/native-switch/packages
cp -R "$pkg/notices" artifacts/native-switch/packages/notices
```

`BUILD.sh` ограничивает GOPROXY локальным каталогом. В архиве нет самого компилятора, npm-кеша, SDK или образов OpenWrt. Для быстрой проверки одной цели используйте `PROFILES=router TARGETS=linux/amd64 unshare -n sh BUILD.sh "$scratch/one"`. Для всей матрицы сопоставьте строки manifest.txt по сборке и архитектуре с исходным `artifacts/native-switch/final/manifest.txt`. Клиентский архив уже включает правки. Базовый коммит для клиентских патчей — 9634bfe после объединения Windows 0.19.0 и OpenWrt 0.1.21. Для отдельного отката в копии выполните `git apply -R <патч>`, для возврата `git apply <патч>`. Сначала проверяйте применимость через `--check`.

## Обычная сборка из репозитория

Из корня проекта в Linux. Должен быть доступен кеш модулей или обычный проверяемый Go proxy. Не отключайте проверку go.sum.

```sh
set -eu
export OUT="$PWD/artifacts/native-switch" GOTOOLCHAIN=local
cd obhod-core
go mod download
sh scripts/matrix.sh "$OUT/final"
sh scripts/test-build.sh "$OUT/validation" linux
sh scripts/test-build.sh "$OUT/validation" windows-minimal
sh scripts/test-build.sh "$OUT/validation" windows
CC=x86_64-w64-mingw32-gcc sh scripts/test-build.sh "$OUT/validation" windows-race
python3 scripts/notices.py "$OUT/final" "$OUT/packages/notices"
```

Для linux нужен стандартный C-компилятор при запуске race. Проверочные программы Windows с race требуют отдельного кросс-компилятора MinGW с runtime версии 8 или новее. Скрипт проверяет наличие libsynchronization.a. См. [рекомендации Go для Windows](https://go.dev/doc/articles/race_detector) и [настройку cgo при кросс-сборке](https://pkg.go.dev/cmd/cgo). В публичную матрицу эти проверочные программы не включаются. Все поставляемые файлы Native собираются с CGO_ENABLED=0.

## Эталон для испытаний

Соберите 1.13.21-obhod.5 из сохранённого в проекте исходного архива. Для чистой сборки передайте каталог `release/network-core5` из исходной копии отдельно. Инструкции ниже выполняются из корня в Linux с Go 1.26.10.

```sh
set -eu
export OUT="$PWD/artifacts/native-switch" GOTOOLCHAIN=local
mkdir -p "$OUT/baseline"
ref=$(mktemp -d)
(
  cd release/network-core5
  grep 'obhod.5-source' SHA256SUMS | sha256sum -c -
  tar xzf sing-box-1.13.21-obhod.5-source.tar.gz -C "$ref"
  cd "$ref"/*-source
  for a in amd64 arm64 mipsle; do sh BUILD.sh "$a" lite linux; done
  sh BUILD.sh amd64 lite windows
  cp binaries/sing-box-* "$OUT/baseline/"
)
```

Для строки alpha использован отдельный архив 1.15.0-alpha.13-obhod.2. В исходном рабочем пространстве это соседний worktree. При его отсутствии пропустите соответствующий аргумент в benchmark.py, сравнение с alpha будет недоступно. Штатный Windows-исполняемый файл взят отдельно из фактического runtime рабочего дерева.

```sh
alpha=../obhod-sing-box-1.15/.tmp/dns-lifecycle
arc=$alpha/sing-box-1.15.0-alpha.13-obhod.2-source.tar.gz
echo "4e15a3c6dba78f4dd15a6b74a8e31443638d69832aa2205c39680797e9a755a3  $arc" | sha256sum -c -
cp "$alpha/binaries/sing-box-linux-amd64-lite" "$OUT/baseline/alpha-linux"
echo "092750c256bb8acb41a3fc186107b18077504d1d5d9cadcb65f60373a78d511b  $OUT/baseline/alpha-linux" | sha256sum -c -
extra=$(mktemp -d)
tar xzf "$arc" -C "$extra"
(
  cd "$extra"/*-source
  sh BUILD.sh amd64 lite windows
  cp binaries/sing-box-windows-amd64-lite.exe "$OUT/baseline/alpha-windows-lite.exe"
)
```

## Два выхода, DNS и сбои

На Linux amd64, из `obhod-core`. Порт управления TCP не открывается. Два локальных сервера и адрес назначения выделяются тестом. Для protocol-lab нужны OpenSSL CLI либо Python cryptography и эталонное ядро, запускаемое как сервер на loopback.

```sh
for p in minimal full; do
  python3 scripts/accept.py "$OUT/final/$p/linux-amd64/obhod-core" > "$OUT/final/$p/linux.json"
done
full="$OUT/final/full/linux-amd64/obhod-core"
router="$OUT/final/router/linux-amd64/obhod-core"
python3 scripts/dns-lab.py "$full" > "$OUT/final/full/dns-linux.json"
unshare -n sh -ec 'ip link set lo up; python3 scripts/udp-lifetime.py "$1"' _ "$full" > "$OUT/final/full/udp-lifetime-linux.json"
python3 scripts/protocol-lab.py "$full" "$OUT/baseline/sing-box-linux-amd64-lite" > "$OUT/final/full/protocols-linux.json"
python3 scripts/protocol-lab.py "$full" "$OUT/baseline/sing-box-linux-amd64-lite" --tls-variants > "$OUT/final/full/tls-linux.json"
python3 scripts/check-demo.py "$full" > "$OUT/final/full/demo-linux.json"
python3 scripts/resource-lab.py "$full" --rounds 10000 > "$OUT/final/resources-linux.json"
```

Следующие команды требуют изолированной Linux-среды с разрешёнными TUN, iproute2, nftables, openssl, cgroup v2 и правами для создания пространств имён. На основной машине Windows работа с драйвером и системными настройками не выполняется.

```sh
unshare -n python3 scripts/tun-lab.py "$router" --stack system > "$OUT/final/system.json"
for stack in gvisor mixed; do
  unshare -n python3 scripts/tun-lab.py "$full" --stack "$stack" > "$OUT/final/$stack.json"
done
unshare -n python3 scripts/router-lab.py "$router" > "$OUT/final/wan.json"
unshare -m -n -p -f --mount-proc python3 scripts/resource-lab.py "$full" --pressure > "$OUT/final/pressure.json"
```

Для проверки WebRTC в Linux дополнительно нужны Node, установленный Playwright с совместимым Chromium Headless Shell, `setpriv` и непривилегированный пользователь `nobody`. Здесь проверен Node 24.22.0, Playwright 1.66.0-alpha-2026-11-18 с Chromium 159.0.8154.6 (ревизия 1255). Задайте `PW` как путь к каталогу с `node_modules/playwright`, `node_modules/playwright-core` и `browsers/chromium_headless_shell-1255`. Все три каталога должны быть доступны на чтение и проход пользователю nobody. Для закрытого домашнего каталога используйте отдельную копию только этих зависимостей. Во время опыта браузер в тестовой LAN загружает локальную страницу с `RTCPeerConnection`, получает синтетический ICE-адрес и передаёт результат тесту на loopback. Изображение страницы и каталог профиля временные.

```sh
for p in router full; do
  unshare -n python3 scripts/webrtc-lab.py "$OUT/final/$p/linux-amd64/obhod-core" \
    "$PW/node_modules/playwright/cli.js" "$PW/browsers" > "$OUT/final/webrtc-$p.json"
done
```

## Windows amd64

Используйте PowerShell 7, Node.js с npm и Python 3.11. Для Electron нужны зависимости из package-lock.json. В чистую копию положите штатный `windows/runtime/sing-box.exe` с SHA-256 из [runtime-components.json](../../legal/runtime-components.json). Инструкции и версия этого отдельного исполняемого файла находятся в [BUILDING_RUNTIME.md](../../windows/docs/BUILDING_RUNTIME.md). Проверка CLI и DNS без Electron доступна без него. Из корня проекта выполняются следующие команды.

```powershell
$ErrorActionPreference = 'Stop'
$out = (Resolve-Path 'artifacts/native-switch').Path
if (!(Test-Path windows/runtime/sing-box.exe)) {
    Copy-Item "$out/packages/windows/win-unpacked/resources/runtime/sing-box.exe" windows/runtime/sing-box.exe
}
if ((Get-FileHash windows/runtime/sing-box.exe).Hash -ne '00302B3785EE7F3F896DF4D027707543202D082300E60719A51B21F5FC9A5917') {
    throw 'Unexpected Windows runtime'
}
& ./obhod-core/scripts/test-windows.ps1 "$out/validation/windows-minimal"
& ./obhod-core/scripts/test-windows.ps1 "$out/validation/windows" -Repeat 2
& ./obhod-core/scripts/test-windows.ps1 "$out/validation/windows-race"
foreach ($p in 'minimal','full') {
    python obhod-core/scripts/accept.py "$out/final/$p/windows-amd64/obhod-core.exe" > "$out/final/$p/windows.json"
    if ($LASTEXITCODE) { throw "accept failed $p" }
}
$full = "$out/final/full/windows-amd64/obhod-core.exe"
python obhod-core/scripts/dns-lab.py $full > "$out/final/full/dns-windows.json"
python obhod-core/scripts/udp-lifetime.py $full > "$out/final/full/udp-lifetime-windows.json"
python obhod-core/scripts/resource-lab.py $full --rounds 10000 > "$out/final/resources-long-windows.json"
python obhod-core/scripts/resource-lab.py $full --rounds 30000 --trace-threads > "$out/final/resources-threads-windows.json"
python obhod-core/scripts/protocol-lab.py $full "$out/baseline/sing-box-windows-amd64-lite.exe" > "$out/final/full/protocols-windows.json"
python obhod-core/scripts/protocol-lab.py $full "$out/baseline/sing-box-windows-amd64-lite.exe" --tls-variants > "$out/final/full/tls-windows.json"
python obhod-core/scripts/check-demo.py $full > "$out/final/full/demo-windows.json"
npm ci
npm test *> "$out/validation/clients-archive.log"
if ($LASTEXITCODE) { throw 'Client tests failed' }
npm run test:ui *> "$out/validation/ui-archive.log"
if ($LASTEXITCODE) { throw 'UI tests failed' }
$env:OBHOD_NATIVE_UI_DIR = ''
$env:OBHOD_NATIVE_BINARY = $full
$env:OBHOD_NATIVE_PROXY_BINARY = "$out/final/router/windows-amd64/obhod-core.exe"
$env:OBHOD_LAB_PROXY = ''
& node_modules/.bin/electron.cmd . --native-ui-lab
$env:OBHOD_LAB_PROXY = 'mock'
& node_modules/.bin/electron.cmd . --native-ui-lab
$env:OBHOD_LAB_PROXY = ''
node scripts/native-windows-package.js "$out/final" "$out/packages" portable
node scripts/native-windows-package.js "$out/final" "$out/packages" verify *> "$out/validation/verify-archive.log"
if ($LASTEXITCODE) { throw 'Runtime verification failed' }
```

Режим mock подменяет только доступ к системному прокси. Запускаются настоящие main, preload, renderer, DPAPI, каналы и ядра. Для сравнения с 1.13.21 нужен дополнительный испытательный сервер по пути из команды. Electron-builder использует локальную установку Electron, инструменты сборки portable и при отсутствии кеша может потребовать доступ к их источникам. Публикация отключена. Файл portable не подписан, его запуск требует повышения прав. На рабочем компьютере его не запускали.

## Только выделенная виртуальная машина Windows

Нужна одноразовая Windows amd64 со снимком перед опытом, изолированным виртуальным коммутатором со шлюзом без внешнего доступа и правами администратора. На ней заранее помещается текст `OBHOD DISPOSABLE WINDOWS VM` в `C:\ObhodNativeLab\dedicated.txt`. Сценарий проверяет маркер, модель компьютера, отсутствие старых ресурсов и права. Для ui-tun нужен весь проект с зависимостями. Восстановите снимок до следующего опыта.

```powershell
$bin = 'artifacts/native-switch/final/full/windows-amd64/obhod-core.exe'
python obhod-core/scripts/windows-vm.py $bin system-proxy
python obhod-core/scripts/windows-vm.py $bin tun
python obhod-core/scripts/windows-vm.py $bin ui-tun
```

Первый опыт меняет и восстанавливает параметры WinINet, второй создаёт Wintun и проверяет правило приложения, третий сохраняет через реальный интерфейс Electron с наблюдением индекса Wintun. Выполнение на физической машине исключено. Ограничения и фактические результаты вынесены в [отчёт](RESULTS.md).

## Пакеты OpenWrt и стенд LuCI

На Linux amd64 или WSL Ubuntu требуются Go 1.26.10, Python с поддержкой SSL, OpenSSL CLI, tar, gzip, mkfs.ext4, iproute2 с tuntap, util-linux, nftables и QEMU system для x86_64 с SeaBIOS, AArch64 и MIPSel. Для создания APK используется apk-tools 3 с mkpkg, на стенде локальный apk.static 3.0.8-r0, SHA-256 `9c16dbcc6328da9c62906c6ba27f96a228b09327230ef7febea694ff15fc942d`. Если он установлен в PATH, задайте `APK=$(command -v apk)`. Это инструмент сборочной системы. В госте работают штатные opkg или apk по версии образа.

Из корня репозитория. Первый вызов prepare-openwrt.py с `--urls` печатает адреса и контрольные суммы. Вызов без флагов загружает отсутствующие файлы OpenWrt по HTTPS. При заполненном каталоге `.tmp/openwrt-tools` достаточно `--verify`. Используются образы [x86](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/), [Arm SystemReady](https://downloads.openwrt.org/releases/25.12.6/targets/armsr/armv8/) и [Malta little endian](https://downloads.openwrt.org/releases/25.12.6/targets/malta/le/). Два релиза и хеши модулей зафиксированы в сценарии и файлах `testdata/openwrt-*.sha256`.

```sh
set -eu
ROOT=$PWD
OUT="$ROOT/artifacts/native-switch"
APK=${APK:-"$ROOT/.tmp/openwrt-tools/sbin/apk.static"}
cd obhod-core
python3 scripts/prepare-openwrt.py --urls
python3 scripts/prepare-openwrt.py
python3 scripts/prepare-openwrt.py --verify
sh scripts/build-router-check.sh "$OUT/packages/lab"
python3 scripts/notices.py "$OUT/final" "$OUT/packages/notices"
python3 ../scripts/native-packages.py --matrix "$OUT/final" \
  --notices "$OUT/packages/notices" --output "$OUT/packages/openwrt" \
  --apk "$APK" --profiles router full
(cd "$OUT/packages/openwrt" && sha256sum -c SHA256SUMS)
for d in validation validation-full; do
  mkdir -p "$OUT/$d"
  cp -R "$OUT/packages/openwrt" "$OUT/$d/"
done
for a in amd64 arm64 mipsle; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$a" GOMIPS=softfloat \
    go build -tags native_vm -trimpath -buildvcs=false -ldflags='-s -w' \
    -o "$OUT/validation/guest-$a" ./scripts/vmtest
  cp "$OUT/validation/guest-$a" "$OUT/validation-full/"
done
```

Из PowerShell в корне после `npm ci`. Укажите WSL-дистрибутив Ubuntu, где доступны подготовленные инструменты. Скрипт вызывает `wsl.exe -d Ubuntu -u root` и проверяет отдельные пространства имён монтирования, PID и сети до создания TAP. При установленном QEMU переменную OBHOD_VM_QEMU оставьте пустой. Для локальной распаковки из пакетов Ubuntu укажите путь до её каталога `usr` в файловой системе WSL. В нём требуются `bin/qemu-system-*`, `share/qemu`, `share/seabios/bios-256k.bin` и `lib/x86_64-linux-gnu`.

```powershell
$out = (Resolve-Path artifacts/native-switch).Path
$env:OBHOD_LAB_DEBUG = '1'
foreach ($p in 'router','full') {
    $dest = if ($p -eq 'router') { 'validation' } else { 'validation-full' }
    $env:OBHOD_LAB_DIR = "$out/final/$p"
    $env:OBHOD_VM = "$out/$dest"
    $env:OBHOD_VM_PROFILE = $p
    foreach ($a in 'amd64','arm64','mipsle') {
        $env:OBHOD_VM_ARCH = $a
        $env:OBHOD_VM_RAM = if ($a -eq 'mipsle') { '128' } else { '192' }
        foreach ($v in '24.10.4','25.12.6') {
            & node_modules/.bin/electron.cmd scripts/native-luci-lab.js $v *> "$out/$dest/ui-$a-$v.log"
            if ($LASTEXITCODE) { throw "LuCI $p $a $v" }
        }
    }
}
```

Стартует чистая VM без выхода во внешнюю сеть. Первый запуск устанавливает три проверенных пакета и зависимости. Второй открывает тот же диск. В нём сохранены только тестовые настройки. Сценарий управляет RPC через виртуальную последовательную консоль. LuCI загружается в скрытом Chromium, сетевые вызовы адаптированы для этого канала. Установка из публичного репозитория, аутентификация через uhttpd и конкретный Wi-Fi-чип в этот тест не входят. Итоги сохраняются в `vm-luci-<архитектура>-<версия>.json`, журналы консоли — рядом в `vm/`.

Внутри этой VM до аварии тестовый агент оставляет в контейнере dnsmasq устаревшую копию конфигурации с другим портом на loopback. На диске и в UCI уже указано 1053. При восстановлении агент удерживает блокировку firewall4 ещё 5 с после появления нового TUN. Сценарий проверяет, что до освобождения блокировки служба не объявила готовность и не потеряла этот интерфейс. Далее сверяются PID настоящего dnsmasq, видимый ему файл, ответы DNS и выходы TCP. В `vm.dnsJail` записаны PID старого, исправленного и запущенного после второй загрузки сервера. Управление по последовательной консоли доступно только в госте с маркером `obhod_lab=disposable`.

При явном отказе захвата блокировки до запуска фонового задания или передачи кандидата стенд регистрирует отказ и ограниченно повторяет действие. Для кнопок дополнительно проверяется неизменность исходной ревизии и черновика. После потери ответа на `stop` повторной команды нет. Поле `vm.crashStopReply` отличает ответ от проверки по фактической остановке. В обоих случаях тест сверяет флаги службы, UCI, правила, таблицы и маршруты.


После проверки обновления списка команда `firewallOnly` выполняет отдельный `/etc/init.d/firewall restart`, а затем `/etc/init.d/firewall reload` при удерживаемой блокировке записи настроек. Стенд ждёт три правила с исходным владельцем в fw4 после каждого события и проверяет новый TCP-запрос из LAN через B до явной перезагрузки настроек Обхода. `vm.firewallOnly` содержит время до первого успешного наблюдения после возврата команды (в мс). В него входят задержка опроса и выполнение команды nft в эмуляторе.

После смены WAN агент `slowRecover` получает штатную блокировку записи настроек через operation.uc и захватывает `/var/run/fw4.lock`. Первая команда `control recover` должна дождаться записи. Вторая, пришедшая до снятия первой блокировки, объединяется с ожидающей. Агент проверяет количество ожидающих по системному журналу и освобождает блокировку записи. Он удерживает fw4 до появления `networkPending` с кодом `firewall_failed` у запущенного ядра. После освобождения fw4 проверяет ответ `reconciled`, прежние PID, время старта, активную ревизию, поколение и ifindex. Итог в `vm.liveRecovery`. После аварии и явной остановки тот же вызов на выключенной службе не должен её запустить. Это подтверждает `vm.disabledRecovery`.

Запускайте гостевые машины последовательно, как в примере. При параллельной эмуляции время работы заметно увеличивается. Подготовка искусственной блокировки допускает до 15 с на завершение предыдущего обновления fw4. Время между чтением первых 64 КиБ и разрешением продолжить загрузку записывается в `download.heldSeconds` и `background.heldSeconds`. В тесте LuCI приёмник ждёт до 240 с. На один цикл с двумя загрузками ОС отводится 30 минут. Это ограничения стенда, таймеры службы указаны в [конфигурации](CONFIGURATION.md).

## Сравнение и сбор доказательств

Для воспроизводимого сравнения на одной машине завершите другие нагрузочные тесты. Используйте отдельный каталог на серию и не выбирайте повторы по результатам. Скрипт возвращает ненулевой код при ошибке передачи или первого выхода и записывает JSON всех завершённых попыток, в том числе ошибочных. Проверка непрерывности вынесена в `continuity`. Старый backend меняется через перезапуск. Процесс замера не включает Electron или LuCI.

Linux в каталоге `obhod-core`, при установленной переменной OUT, указанной выше.

```sh
CGO_ENABLED=0 go test -tags with_utls,with_gvisor,with_quic,with_wireguard,with_awg \
  -run '^$' -bench '^BenchmarkList$' -benchmem -benchtime=1s -count=3 ./internal/core \
  > "$OUT/validation/list-bench.log"
python3 scripts/benchmark.py --repeat 3 --output "$OUT/measurements/linux" \
  --binary native-full="$OUT/final/full/linux-amd64/obhod-core" \
  --binary native-standard="$OUT/final/standard/linux-amd64/obhod-core" \
  --binary stable="$OUT/baseline/sing-box-linux-amd64-lite" \
  --binary alpha="$OUT/baseline/alpha-linux"
python3 scripts/probe-lab.py --output "$OUT/validation/probe-linux.json" \
  --binary native-full="$OUT/final/full/linux-amd64/obhod-core" \
  --binary stable="$OUT/baseline/sing-box-linux-amd64-lite" \
  --binary alpha="$OUT/baseline/alpha-linux"
```

Отдельный `probe-lab.py` выдерживает реальный пятиминутный интервал. Локальные приёмники различают узлы по синтетическим идентификаторам SOCKS5. В каждой серии ожидается ровно по одному запросу от каждого из 50 узлов. В перерыве Native проходит 20 сохранений правил. В JSON остаются метки узлов и времена без пароля. Ошибка старта одного эталона не отменяет сбор показаний остальных.

Windows PowerShell 7 из корня. Сводка bench-report проверяет размеры, SHA данных, параметры и версии. evidence сверяет матрицу, хеши фактически запущенных файлов, результаты и наблюдения приёмников. Последнюю команду запускайте после получения всех двенадцати отчётов VM и двух отчётов UI Windows. Для полной сводки нужны оба эталона и Windows runtime.

```powershell
$out = (Resolve-Path artifacts/native-switch).Path
$bins = @(
  '--binary', "native-full=$out/final/full/windows-amd64/obhod-core.exe",
  '--binary', "stable=$out/baseline/sing-box-windows-amd64-lite.exe",
  '--binary', "alpha=$out/baseline/alpha-windows-lite.exe",
  '--binary', 'shipped=windows/runtime/sing-box.exe'
)
$all = $bins[0..1] + @('--binary',"native-standard=$out/final/standard/windows-amd64/obhod-core.exe") + $bins[2..7]
python obhod-core/scripts/benchmark.py --repeat 3 --output "$out/measurements/windows" @all
python obhod-core/scripts/probe-lab.py --output "$out/validation/probe-windows.json" @bins
python obhod-core/scripts/bench-report.py "$out/measurements"
python obhod-core/scripts/evidence.py $out --full-vms > "$out/validation/evidence.json"
if ($LASTEXITCODE) { throw 'Evidence check failed' }
```


Сохраняйте незавершённые запуски. Если один из эталонов не собрал полное измерение, для повтора задайте новый номер и тот же профиль нагрузки. Например, после трёх исходных прогонов на Windows используйте `python obhod-core/scripts/benchmark.py --repeat 1 --start 4 --output "$out/measurements/windows" --binary shipped=windows/runtime/sing-box.exe`. Затем заново выполните bench-report и evidence. Полная сверка требует три полных измерения в каждой серии и включает в отчёт все ошибки.

Для расширенной сверки повторите измерение с двумя полными интервалами по 5 минут. Эти файлы хранятся отдельно, первый прогон сохраняется. Команда возвращает код 1, если хотя бы один участник пропустил проверку какого-либо узла. Сверка допускает зафиксированные отклонения эталонов. На Linux из `obhod-core` выполните следующий запуск.

```sh
python3 scripts/probe-lab.py --waves 3 --output "$OUT/validation/triple-linux.json" \
  --binary native-full="$OUT/final/full/linux-amd64/obhod-core" \
  --binary stable="$OUT/baseline/sing-box-linux-amd64-lite" \
  --binary alpha="$OUT/baseline/alpha-linux"
```

На Windows из корня проекта используйте уже заданные `$out` и `$bins`.

```powershell
python obhod-core/scripts/probe-lab.py --waves 3 --output "$out/validation/triple-windows.json" @bins
```

## Дополнительная проверка целевых процессоров

Первый путь работает на Linux amd64 с QEMU user 8.2.2. Проверялись только локальные SOCKS, HTTP и UDP, без TUN. Файлы эмулятора для измерений извлечены из подписанного индекса Ubuntu noble universe, пакет `qemu-user-static` версии `1:8.2.2+ds-0ubuntu1`, SHA-256 `83ad62bfe0e28a5645cb6a40d8b99e7a629fdac9e1a9cea9949d1c59a01322c7`. Команды выполняются в `obhod-core`. Путь до двух бинарников эмулятора должен быть в PATH.

```sh
set -eu
d="$OUT/final/emulator8"
mkdir -p "$d"
for a in arm64 mipsle; do
  case "$a" in
    arm64) emu=qemu-aarch64-static ;;
    mipsle) emu=qemu-mipsel-static ;;
  esac
  "$emu" --version > "$d/$a.version"
  python3 scripts/protocol-lab.py "$OUT/final/full/linux-$a/obhod-core" "$OUT/baseline/sing-box-linux-amd64-lite" \
    --tls-variants --emulator "$emu" > "$OUT/final/full/tls-$a.json"
  for p in router full; do
    exe="$OUT/final/$p/linux-$a/obhod-core"
    python3 scripts/accept.py "$exe" --emulator "$emu" > "$d/$a-$p-accept.json"
    python3 scripts/protocol-lab.py "$exe" "$OUT/baseline/sing-box-linux-amd64-lite" \
      --emulator "$emu" > "$d/$a-$p-protocols.json" 2> "$d/$a-$p-protocols.log"
  done
done
```

Второй путь загружает OpenWrt на гостевом процессоре. Выполните подготовку пакетов, образов и гостевого клиента из раздела выше. Нужны привилегии для создания пространств имён, TAP и одноразового диска. Без переменных окружения требуется доступность qemu-system-aarch64, qemu-system-mipsel и qemu-system-x86_64 в PATH. Для отдельной распаковки QEMU задайте QEMU с полным путём до qemu-system-x86_64, QL до share/qemu и QB до файла SeaBIOS. В примере используются обычные пути установки.

```sh
set -eu
v=25.12.6
for a in amd64 arm64 mipsle; do
  ram=192
  if [ "$a" = mipsle ]; then ram=128; fi
  d="$OUT/validation"
  python3 scripts/openwrt-vm.py "$OUT/final/router/linux-$a/obhod-core" \
    --version "$v" --arch "$a" --profile router --ram "$ram" \
    --packages "$d/openwrt" --agent "$d/guest-$a" --logs "$d/vm-protocols" \
    --peer "$OUT/baseline/sing-box-linux-amd64-lite" \
    > "$d/guest-$a-$v-protocols.json" 2> "$d/guest-$a-$v-protocols.log"
done
```

Первый обмен использует атомарный rename манифеста при включённом наблюдателе. Остальные отправляют apply через закрытый локальный IPC. В каждой комбинации происходит переход с A на B под нагрузкой. Первый ответ B разрешает приёмнику A отдать остаток файла. После ошибки аутентификации проверяются счётчики приёмников, затем подключение через B с валидными параметрами. Программа в VM допускает только тестовую сеть, в командной строке используются пути к файлам и имена действий. Для быстрого повтора одной комбинации добавьте `--cases trojan-tls`. Проверка настоящего сохранения через LuCI остаётся отдельным испытанием.

## Память внутри OpenWrt

Сравнение в гостях 25.12.6 использует подготовленные выше образы QEMU, три агента `validation/guest-архитектура`, штатные файлы `baseline/sing-box-linux-архитектура-lite` и каталог `packages/openwrt`. На каждой архитектуре работает один виртуальный процессор. Тест устанавливает пакет router, затем запускает оба ядра по очереди с локальным прокси при выключенной службе. Для сравнения доступны 128 МиБ на Malta и 192 МиБ на ARM64 virt и x86_64. Требуются те же настройки QEMU и разрешения на изолированные пространства имён. Выполняйте из `obhod-core` после остальных измерений.

```sh
set -eu
d="$OUT/validation/vm-bench"
mkdir -p "$d"
export CGO_ENABLED=0 GOOS=linux GOMIPS=softfloat
for a in amd64 arm64 mipsle; do
  GOARCH="$a" go vet -tags native_bench ./scripts/vmbench
  GOARCH="$a" go build -tags native_bench -trimpath -buildvcs=false -ldflags="-s -w" \
    -o "$d/measure-$a" ./scripts/vmbench
done
(cd "$d" && sha256sum measure-* > SHA256SUMS)
rc=0
for a in amd64 arm64 mipsle; do
  python3 scripts/vm-bench.py --root "$OUT" --arch "$a" --guest "$d/measure-$a" \
    --output "$d/$a.json" > "$d/$a.log" 2>&1 || rc=1
  tail -8 "$d/$a.log"
done
test "$rc" = 0
```

Приведённый сценарий не запускается на установленном роутере. В каждой VM восемь прогонов с чередованием порядка. Входные списки и оба исполняемых файла проверяются по SHA-256 до измерения. В каждой точке сверяется выбор выхода для IP и имени, после прогрева и двух секунд ожидания читаются `/proc/PID/status`, `stat`, `fd` и `/proc/meminfo` гостя. В журнал входят длительность до первого верного решения, ранние ответы, принятые запросы и количество проверок. В конце сверяется состояние службы и DNS. При ошибке откройте файл соответствующей архитектуры и журнал загрузки в `vm-bench-logs`.

## Автономная проверка на выделенном роутере

Для этой проверки не нужны Python, Go или Node.js на роутере. [Утилита](../../obhod-core/scripts/routercheck/main.go) создаёт собственный временный каталог в `/tmp`, Unix socket, три локальных приёмника и запускает дочерний `/usr/bin/obhod-core` в режиме `local-proxy`. Управление через отдельный IPC. Все адреса лежат в 127.0.0.0/8. Не используются TUN, UCI, служба procd, системный DNS и пользовательский профиль. Приёмники обслуживают только контрольный адрес без выхода во внешнюю сеть.

Сначала соберите утилиту командой `sh scripts/build-router-check.sh "$OUT/packages/lab"` из `obhod-core`. Для проверки тех же файлов в трёх одноразовых OpenWrt выполните следующие команды в подготовленной среде QEMU system из предыдущего раздела.

```sh
set -eu
v=25.12.6
d="$OUT/validation"
(cd "$OUT/packages/lab" && sha256sum -c SHA256SUMS)
for a in amd64 arm64 mipsle; do
  ram=192
  if [ "$a" = mipsle ]; then ram=128; fi
  python3 scripts/openwrt-vm.py "$OUT/final/router/linux-$a/obhod-core" \
    --version "$v" --arch "$a" --profile router --ram "$ram" \
    --packages "$d/openwrt" --agent "$d/guest-$a" --logs "$d/vm-stand" \
    --router-check "$OUT/packages/lab/obhod-router-check-$a" \
    > "$d/guest-$a-$v-stand.json" 2> "$d/guest-$a-$v-stand.log"
done
```

На физическом устройстве используйте только выделенный изолированный стенд с разрешением владельца, консолью и остановленным Обходом. Установите подходящий проверенный пакет Native. Для AX3000T выберите `arm64`, для mipsel_24kc — `mipsle`, для x86_64 — `amd64`. Перенесите в отдельную пустую папку на стенде файл `obhod-router-check-<архитектура>` и `SHA256SUMS` из `packages/lab`. Из этой папки проверьте файл и сопоставьте хеш ядра с `final/manifest.txt` для выбранной архитектуры и профиля.

```sh
set -eu
a=arm64
check="obhod-router-check-$a"
grep "  $check\$" SHA256SUMS | sha256sum -c -
sha256sum /usr/bin/obhod-core
/usr/bin/obhod-core capabilities
```

Если хеши совпали, IPC и schema равны 1, запустите в той же оболочке.

```sh
chmod 700 "$check"
./"$check" --loopback
```

Код 0 с `result=PASS` требует удержания загрузки 2 МиБ через A, перехода на B, отказа по `$.rules[0].target`, повторного B и отката на A. Проверяются PID, время старта, смена поколений, точный порядок обращений, `direct=0` и SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. Сохраните JSON вместе с моделью, версией OpenWrt и профилем сборки. Этот опыт проверяет только локальный прокси. Для приёмки TUN, прошивки и LuCI нужен отдельный прогон с двумя контролируемыми выходами и тестовым LAN-клиентом.

## Совместимость с WireGuard и AmneziaWG

Выполняйте из obhod-core на Linux с установленными iproute2, util-linux, Python cryptography, Go 1.26.10 и эмуляторами из предыдущего раздела. В переменной `ZIP` укажите `amnezia-box-57276220a20679cad762c9644f6abdaf39ab7688-source.zip` из каталога release или комплекта исходников клиента. Скрипт проверяет контрольную сумму. На стенде использовался локальный кеш модулей нужной версии. На чистой машине потребуется доступ к модулям при сборке тестового сервера.

```sh
set -eu
peer="$OUT/baseline/wire-peer"
sh scripts/build-wire-peer.sh "$ZIP" "$peer" > "$OUT/baseline/wire-peer.log"
d="$OUT/final/full"
unshare -n python3 scripts/wire-lab.py "$d/linux-amd64/obhod-core" "$peer" > "$d/wire-amd64.json"
for a in arm64 mipsle; do
  case "$a" in
    arm64) emu=qemu-aarch64-static ;;
    mipsle) emu=qemu-mipsel-static ;;
  esac
  unshare -n python3 scripts/wire-lab.py "$d/linux-$a/obhod-core" "$peer" --emulator "$emu" > "$d/wire-$a.json"
done
```

Сервер собирается из исходников клиентского проекта в отдельный ELF с тегами `with_gvisor,with_wireguard,with_awg` без установленных системных устройств. Он работает только во время теста в новом пространстве имён, где есть лишь loopback. Временные ключи создаёт cryptography. Ключи и файлы настроек в отчёт не попадают. Для каждого протокола проверяются TCP и UDP обеих версий IP, прежний ключевой идентификатор с другим PSK, замена пары, удержание старых UDP-сессий и контрольная сумма 2 МиБ через A. Проверка намеренно использует адреса назначения, отсутствующие в сети стенда. Обмен засчитывается по записям на обоих принимающих выходах. Для Linux это отдельная сборка сервера из исходников Windows-клиента. В Native нет зависимости от этого процесса.

## Фаззинг и исходные пакеты

Из корня модуля Go. При сборке собственного архива замените REF исходным каталогом `source` из распакованного 1.13.21-obhod.5. Для клиентских патчей нужен ZIP с исходными файлами до правок в путях относительно корня. В комплекте уже лежат полученные независимые патчи.

```sh
FULL=with_utls,with_gvisor,with_quic,with_wireguard,with_awg
mkdir -p "$OUT/validation/fuzz"
for pair in config:Parse config:SchemaView control:Inotify core:Index proxy:SocksDatagram ruleset:SRS transport:GRPC vision:VisionFrames; do
  pkg=${pair%:*}
  target=${pair#*:}
  go test -tags "$FULL" -run '^$' -fuzz "^Fuzz${target}$" -fuzztime 25s -parallel 2 "./internal/$pkg" \
    > "$OUT/validation/fuzz/$pkg-$target.log" 2>&1 || exit 1
done
python3 scripts/source.py --upstream "$REF" --packages "$OUT/packages"
cd ..
git archive --format=zip --output="$OUT/before.zip" 9634bfe
python3 scripts/native-client-sources.py --before "$OUT/before.zip" \
  --output "$OUT/packages/clients" \
  --legacy release/amnezia-box-57276220a20679cad762c9644f6abdaf39ab7688-source.zip
python3 obhod-core/scripts/delivery.py "$OUT/packages" --write
python3 obhod-core/scripts/delivery.py "$OUT/packages"
```

Последние две команды выполняются после сборки всех пакетов. Для проверки уже полученного комплекта пропустите `--write` и сверяйте опубликованную отдельно сумму самого манифеста. Проверить все перечисленные файлы также можно командой `sha256sum -c SHA256SUMS` из каталога packages. Журналы сборки в корне packages и отладочные настройки electron-builder не входят в комплект.

Для полной сверки после дополнительных стендов выполните из каталога obhod-core следующую команду. Потребуются все файлы измерений, исходные архивы и распакованная Windows-сборка.

```sh
python3 scripts/evidence.py "$OUT" --full-vms --extended --packaged --test-logs > "$OUT/validation/evidence.json"
```

В режиме `--test-logs` используется Python 3.10 или новее. Сверяются именованные прогоны обычных тестов Go и race, хеши тестовых exe, восемь журналов фаззинга, вывод Node с двумя пропусками публичного DoH, флаги интерфейса и проверка распакованной поставки. Для полной сверки нужны логи с обеих ОС. Скрипт рассчитан на этот выпуск, один прогон minimal и два обычных прогона full Windows, один full с race и версию Node из отчёта. Для проверки только сетевых данных и упаковки опустите `--test-logs`.

### Реестр результатов

Вместо последнего вызова evidence.py можно выполнить из `obhod-core` команду `python3 scripts/test-index.py "$OUT"`. Она выполняет ту же полную сверку и создаёт `validation/evidence.json`, `validation/CHECKS.tsv` и `validation/TESTS.html`. Откройте HTML прямо с диска. Для работы ссылок сохраните расположение папок final, validation, validation-full и measurements. Строка GO в двух обычных запусках Windows объединяет повторы. Протокольные случаи разделены по сборкам и стендам. Результат PASS у проверки целостности отчёта допускает документированные неудачи самих испытаний.

Тот же скрипт создаёт `results-0.1.2-experimental.zip`. В нём есть все локальные источники по ссылкам HTML и отдельный `SHA256SUMS` для автономной проверки. Исходники приложений, исполняемые файлы и пакеты находятся в отдельной поставке. Чтобы просматривать материалы без дерева разработки, распакуйте ZIP с сохранением каталогов.
