#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a searchable local result index from verified observations."""
import argparse
import csv
import hashlib
import html
import json
from collections import Counter
from pathlib import Path
import re
from urllib.parse import quote
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import evidence

STATUSES = ("PASS", "FAIL", "NOT_RUN", "BLOCKED")
BASELINES = {"stable": "stable · 1.13.21 lite", "alpha": "alpha · 1.15 lite",
             "shipped": "shipped · 1.14 rc (Windows)"}


def collect(root, proof):
    rows = []
    checked = set()

    def raw(name):
        data = (root/name).read_bytes()
        if hashlib.sha256(data).hexdigest() != proof["inputs"][name]:
            raise ValueError("Observation changed: "+name)
        checked.add(name)
        return data.decode("utf-8-sig")

    def read(name):
        return json.loads(raw(name))

    def add(platform, build, group, test, result, source=""):
        if result not in STATUSES or not test or source and source not in checked:
            raise ValueError((test, result, source))
        rows.append((platform, BASELINES.get(build, build), group, test, result, source))

    def go_tests(platform, build, folder, filenames):
        for file in filenames:
            source = f"validation/{folder}/{file}.log"
            names = Counter(re.findall(r"^--- PASS: (\S+)", raw(source), re.M))
            if not names:
                raise ValueError(source)
            for name, count in names.items():
                suffix = f" × {count}" if count > 1 else ""
                package = file+" / " if folder.startswith("windows") else ""
                add(platform, build, "Go", package+name+suffix, "PASS", source)

    for entry in raw("final/manifest.txt").splitlines():
        pair, _, size, _ = entry.split()
        build, target = pair.split("/")
        source = "final/"+pair+"/version.txt"
        raw(source)
        add("Сборка в WSL2", build, "Матрица", f"{target} · {size} байт · SHA-256 и CGO_ENABLED=0", "PASS", source)
    source = "packages/openwrt/packages.json"
    for pkg in read(source):
        add("Пакеты OpenWrt", pkg["profile"], pkg["release"]+" · "+pkg["arch"],
            Path(pkg["filename"]).name, "PASS", source)
    source = "validation/list-bench.log"
    raw(source)
    for name in proof["checks"]["tests"]["listBench"]:
        add("Linux WSL2", "full", "Списки", name+" × 3", "PASS", source)
    go_tests("Linux WSL2", "minimal", "linux", ["minimal"])
    go_tests("Linux WSL2", "full", "linux", ["full"])
    go_tests("Linux WSL2", "full · race", "linux", ["race"])
    for folder, build in [("windows-minimal", "minimal"), ("windows", "full"), ("windows-race", "full · race")]:
        files = re.findall(r"  \./(\w+)\.test\.exe", raw(f"validation/{folder}/SHA256SUMS"))
        go_tests("Windows", build, folder, files)
    for name, count in proof["checks"]["tests"]["fuzz"].items():
        source = "validation/fuzz/"+name+".log"
        raw(source)
        add("Linux WSL2", "full", "Фаззинг", f"{name} · {count:,} входов".replace(",", " "), "PASS", source)

    source = "validation/clients-archive.log"
    records = []
    for line in raw(source).splitlines():
        match = re.fullmatch(r"([✔﹣]) (.+) \([0-9.]+ms\)( # SKIP)?", line)
        if match:
            records.append((match[2], "NOT_RUN" if match[3] else "PASS"))
    if len(records) != proof["checks"]["tests"]["clients"]["tests"]:
        raise ValueError("Unexpected Node test output")
    for name, status in records:
        add("Windows", "клиенты", "Node.js", name, status, source)
    source = "validation/ui-archive.log"
    for name, ok in json.loads(next(line[15:] for line in raw(source).splitlines()
                                    if line.startswith("UI_TEST_RESULT "))).items():
        add("Windows", "клиенты", "Electron", name, "PASS" if ok else "FAIL", source)

    def result(platform, build, key, label, path):
        report = read(path)
        add(platform, build, key, label, report["result"], path)
        return report

    def protocols(platform, build, path, key="Протоколы"):
        for case in read(path)["cases"]:
            add(platform, build, key, case["name"], case.get("result", case.get("status")), path)

    for osname, platform in [("windows", "Windows"), ("linux", "Linux WSL2")]:
        for build in ("minimal", "full"):
            result(platform, build, "CLI", "A → B, блокировка, отзыв и восстановление", f"final/{build}/{osname}.json")
        for name, label in (("dns", "DNS и FakeIP"), ("udp-lifetime", "Таймеры UDP/53 и STUN"),
                            ("demo", "Демонстрация A → B → A")):
            result(platform, "full", "Сеть", label, f"final/full/{name}-{osname}.json")
        protocols(platform, "full", f"final/full/protocols-{osname}.json")
        protocols(platform, "full", f"final/full/tls-{osname}.json", "Отпечатки TLS")
        source = f"validation/probe-{osname}.json"
        for name, run in read(source)["runs"].items():
            waves = proof["checks"]["probeWaves"][osname+"/"+name]
            label = f'Проверено узлов при старте и через 5 минут · {waves["first"]} / {waves["second"]}'
            add(platform, name, "Группы", label, run["result"], source)
        source = f"validation/triple-{osname}.json"
        for name, run in read(source)["runs"].items():
            again = proof["checks"]["probeWaves"][osname+"/"+name]["followup"]
            label = "Повтор, старт и два интервала по 5 минут · "+" / ".join(map(str, again["counts"]))
            add(platform, name, "Группы", label, run["result"], source)

    for name, build, label in [("windows-ui", "full", "Локальный HTTP"), ("windows-proxy-ui", "proxy", "Имитация WinINet")]:
        result("Windows", build, "Приёмка", "Electron · "+label+" · сохранение и фоновое обновление",
               f"final/full/{name}.json")
    for name, label in [("resources-long-windows", "10 000 изменений"), ("resources-threads-windows", "30 000 изменений")]:
        result("Windows", "full", "Ресурсы", label, f"final/{name}.json")
    for name, label, build in [("resources-linux", "10 000 изменений", "full"), ("pressure", "cgroup 96 МиБ", "full"),
                               ("wan", "WAN и правила ОС", "router"), ("system", "TUN System", "router"),
                               ("mixed", "TUN mixed", "full"), ("gvisor", "TUN gVisor", "full"),
                               ("webrtc-router", "WebRTC / STUN", "router"), ("webrtc-full", "WebRTC / STUN", "full")]:
        result("Linux WSL2", build, "Изоляция" if name != "resources-linux" else "Ресурсы", label, f"final/{name}.json")
    for arch in ("amd64", "arm64", "mipsle"):
        platform = "Linux WSL2" if arch == "amd64" else "QEMU user "+arch
        protocols(platform, "full", f"final/full/wire-{arch}.json")
        if arch == "amd64":
            continue
        protocols(platform, "full", f"final/full/tls-{arch}.json", "Отпечатки TLS")
        for build in ("router", "full"):
            base = f"final/emulator8/{arch}-{build}"
            result(platform, build, "CLI", "A → B, блокировка и отзыв", base+"-accept.json")
            protocols(platform, build, base+"-protocols.json")
    for vm in proof["checks"]["vm"]:
        build, version, arch = vm["profile"], vm["version"], vm["arch"]
        platform = f"OpenWrt {version} · {arch} VM"
        folder = "validation" if build == "router" else "validation-full"
        source = f"{folder}/vm-luci-{arch}-{version}.json"
        report = result(platform, build, "Приёмка", "LuCI · сохранение, подписка, списки, возврат", source)
        if report.get("busyRejections"):
            add(platform, build, "LuCI", "Проверка B при занятом применении перед отказом старой ревизии",
                report["result"], source)
        add(platform, build, "LuCI", "Самостоятельный restart и reload fw4", report["result"], source)
        add(platform, build, "Авария", "Остановка и восстановление DNS после SIGKILL",
            "PASS" if report["stoppedAfterCrash"] else "FAIL", source)
        add(platform, build, "Авария", "Синхронный ответ ubus stop после SIGKILL",
            "PASS" if report["vm"]["crashStopReply"] == "confirmed" else "FAIL", source)
        if version == "25.12.6" and build == "router":
            target = f"{folder}/guest-{arch}-{version}"
            protocols(platform, build, target+"-protocols.json")
            result(platform, build, "CLI", "Автономная проверка роутера", target+"-stand.json")
            source = f"{folder}/vm-bench/{arch}.json"
            runs = Counter()
            for trial in read(source)["trials"]:
                profile = "router" if trial["engine"] == "native" else "stable"
                runs[profile] += 1
                for field, title in (("result", "RSS и выход при замене списка"),
                                     ("checks", "Проверки 50 узлов")):
                    add(platform, profile, "Память VM", f"Прогон {runs[profile]} · {title}",
                        trial[field], source)

    for item in read("measurements/summary.json")["groups"]:
        platform = "Windows" if item["system"] == "windows" else "Linux WSL2"
        for outcome in item["outcomes"]:
            source = "measurements/"+outcome["path"]
            trial = read(source)["trial"]
            tests = [("result", "Обмен и первый маршрут"), ("continuity", "Сохранность четырёх загрузок и фоновый трафик")]
            if not item["profile"].startswith("native-"):
                tests.append(("restartChecks", "Проверки после перезапусков"))
            for field, title in tests:
                status = outcome[field]
                if outcome["path"] not in item["complete"] and status == "NOT_RUN":
                    status = "BLOCKED"
                add(platform, item["profile"], "Сравнение", f"Прогон {trial} · {title}", status, source)
    for platform, label in [("Windows", "Реальный Wintun и системные маршруты"),
                            ("Windows", "Применение и откат WinINet в реестре"),
                            ("Windows", "Сон и физическая смена адаптера"),
                            ("AX3000T", "Физический роутер, LAN, WAN и перезапуск"),
                            ("mipsel_24kc", "Физический роутер, LAN, WAN и перезапуск")]:
        add(platform, "стенд", "Внешний ресурс", label, "NOT_RUN")
    return sorted(rows, key=lambda row: row[2] != "Приёмка")


def write(root, rows):
    folder = root/"validation"
    header = ("Стенд", "Профиль", "Набор", "Проверка", "Результат", "Файл")
    with (folder/"CHECKS.tsv").open("w", encoding="utf-8-sig", newline="") as output:
        tab = csv.writer(output, delimiter="\t")
        tab.writerow(header)
        tab.writerows(rows)
    counts = Counter(record[4] for record in rows)
    buttons = [f'<button type="button" data-value="" aria-pressed="true">Все <b>{len(rows)}</b></button>']
    for code in STATUSES:
        buttons.append(f'<button type="button" data-value="{code}" aria-pressed="false">'
                       f'<i class="{code}"></i>{code} <b>{counts[code]}</b></button>')
    lines = []
    for platform, build, group, name, status, source in rows:
        link = (f'<a href="../{quote(source)}" title="{html.escape(source)}">Данные ↗</a>'
                if source else 'Нет стенда')
        lines.append(f'<tr data-state="{status}"><td><span class="tag {status}">{status}</span></td>'
                     f'<td>{html.escape(platform)}</td><td>{html.escape(build)}</td>'
                     f'<td>{html.escape(group)}</td><td>{html.escape(name)}</td><td>{link}</td></tr>')
    template = Path(__file__).with_suffix(".html").read_text(encoding="utf8")
    page = template.replace("<!--buttons-->", "".join(buttons)).replace("<!--rows-->", "\n".join(lines))
    page = page.replace("<!--scenarios-->", str(sum(r[2] == "Приёмка" for r in rows)))
    (folder/"TESTS.html").write_text(page, encoding="utf8")
    print("Indexed", len(rows), dict(counts))


def archive(root, rows, proof):
    """Include only the indexed observations and reports, leaving binaries separate."""
    created = {"validation/TESTS.html", "validation/CHECKS.tsv", "validation/evidence.json"}
    names = {row[-1] for row in rows if row[-1]}
    names.update(created | {"measurements/REPORT.md", "measurements/summary.json"})
    dest = root/"results-0.1.2-experimental.zip"
    sums = []
    with ZipFile(dest, "w") as bundle:
        def put(name, data):
            entry = ZipInfo(name)
            entry.compress_type = ZIP_DEFLATED
            entry.external_attr = 0o100644 << 16
            bundle.writestr(entry, data)
            sums.append(hashlib.sha256(data).hexdigest()+"  "+name+"\n")

        put("README.txt", (
            "Обход · Native Core 0.1.2-experimental\n\n"
            "Распакуйте ZIP целиком и откройте validation/TESTS.html. Для поиска включите JavaScript.\n"
            "Таблица для импорта находится в validation/CHECKS.tsv, сравнение в measurements/REPORT.md.\n"
            "SHA256SUMS перечисляет файлы этого архива. В Linux выполните sha256sum -c SHA256SUMS.\n"
            "validation/evidence.json описывает проверку полной поставки, включая отдельные бинарники.\n"
            "Результат сверки данных и результаты испытаний указаны отдельно.\n").encode("utf8"))
        for name in sorted(names):
            path = (root/name).resolve(strict=True)
            if not path.is_relative_to(root) or path.relative_to(root).as_posix() != name:
                raise ValueError("Unexpected index path "+name)
            data = path.read_bytes()
            if name not in created:
                if path.suffix not in (".log", ".txt", ".json", ".md"):
                    raise ValueError("Unexpected observation type "+name)
                if hashlib.sha256(data).hexdigest() != proof["inputs"][name]:
                    raise ValueError("Changed observation "+name)
            put(name, data)
        put("SHA256SUMS", "".join(sums).encode("utf8"))
    with ZipFile(dest) as bundle:
        if bundle.testzip() is not None or len(bundle.namelist()) != len(sums):
            raise ValueError("Result archive check failed")
    print("Archived", len(sums), "files", hashlib.sha256(dest.read_bytes()).hexdigest(), dest.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    root = parser.parse_args().root.resolve(strict=True)
    proof = evidence.examine(root, True, True, True, True)
    rows = collect(root, proof)
    write(root, rows)
    (root/"validation/evidence.json").write_text(json.dumps(proof, indent=2)+"\n", encoding="utf8")
    archive(root, rows, proof)
