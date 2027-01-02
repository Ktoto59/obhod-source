# Obhod Native Core 0.2.0-exp.8

[Windows 0.20.1](https://github.com/Ktoto59/obhod-releases/releases/tag/v0.20.1)
и [OpenWrt 0.1.23](https://github.com/Ktoto59/obhod-releases/releases/tag/openwrt-v0.1.23)
выбирают Native для новых профилей. Ядро остаётся экспериментальным.
Обновление сохраняет выбранное ядро, включая sing-box у прежних профилей без переключателя.

- [Выбор ядра и возврат к sing-box](INTEGRATION.md)
- [Совместимость с клиентами и сборка Windows](INTEGRATION.md)
- [Исходники ядра](../../obhod-core/) и [контрольные суммы](../../legal/native-runtime.json)
- [Проверки Windows](https://github.com/Ktoto59/obhod-releases/releases/download/v0.20.1/VALIDATION.md)
  и [OpenWrt](https://github.com/Ktoto59/obhod-releases/releases/download/openwrt-v0.1.23/VALIDATION.md)

Для повторной сборки ядра скачайте `obhod-core-0.2.0-experimental-source.tar.gz`
из соответствующего выпуска. В архиве есть `BUILD.sh`, зависимости и лицензии.
Сверьте SHA-256 архива со списком `SHA256SUMS` из этого же выпуска.

## Соответствие исходников выпуску

Теги `v0.20.1` и `openwrt-v0.1.23` в этом репозитории указывают на общий
публичный снимок исходников. В файлах `release-provenance.json` обоих выпусков
поля `buildCommit` и `sourceCommit` указывают на этот же коммит.

Для проверки дерева ядра выполните из корня этого репозитория
`git rev-parse v0.20.1:obhod-core` и сравните результат с `sourceTree`
в `legal/native-runtime.json`. Код ядра в обоих клиентах соответствует одному дереву.
Документация внутри архива ядра была подготовлена раньше клиентских выпусков.
Для настройки этих версий используйте инструкции выше.

## Архив экспериментов 0.1.x

[Совместимость](COMPATIBILITY.md) · [Конфигурация](CONFIGURATION.md) ·
[Методика](REPRODUCE.md) · [Результаты](RESULTS.md) · [Происхождение](PROVENANCE.md)
