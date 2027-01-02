# SPDX-License-Identifier: Apache-2.0
"""Extra package transitions for the isolated OpenWrt LuCI fixture."""
from hashlib import sha256
import json
import shutil
from unittest.mock import patch


# This script runs only on a guest disk prepared with both sets of packages.
# Test boot semantics: a pending restart needs explicit confirmation.
TRANSITION = r"""#!/bin/sh
set -eu
cd /root/lab
case "$1" in
    packageA) target=A ;;
    packageB) target=B ;;
    *) exit 1 ;;
esac
prior="$(uci -q get obhod.main.enabled)"
case "$prior" in 0|1) ;; *) exit 1 ;; esac
(
echo "Transition $target: shutdown"
if [ "$prior" = 1 ]; then /etc/init.d/obhod shutdown; fi
if pidof obhod-core; then exit 1; fi
test ! -e /var/run/obhod/dns-backup
test ! -e /sys/class/net/obhod-tun
test "$(uci -q get obhod.main.enabled)" = "$prior"
if test -f /etc/apk/world; then
    apk add --no-network --allow-untrusted "/root/lab/$target"/*.apk
    apk info | grep obhod
else
    flag=""
    if [ "$target" = A ]; then flag=--force-downgrade; fi
    opkg $flag install "/root/lab/$target"/*.ipk
    opkg list-installed | grep obhod
fi
sha256sum -c "$target/verify"
cp "$target/verify" verify
test -x /usr/bin/obhod-core
test -x /usr/libexec/obhod/run-native
test -x /usr/libexec/rpcd/obhod
if test "$target" = A; then
    test ! -e /usr/share/nftables.d/ruleset-post/20-obhod-native.nft
else
    test -s /usr/share/nftables.d/ruleset-post/20-obhod-native.nft
fi
echo "Transition $target: validated"
# opkg executes the previous package's prerm, which performs an explicit
# service stop. Record the result before restoring the original choice.
enabled="$(uci -q get obhod.main.enabled)"
echo "$enabled" > /root/lab/after-install
if [ "$prior" = 0 ]; then
    test "$enabled" = 0
elif [ "$enabled" != "$prior" ]; then
    uci set "obhod.main.enabled=$prior"
    uci commit obhod
fi
test "$(uci -q get obhod.main.enabled)" = "$prior"
sync
if [ "$prior" = 1 ]; then /etc/init.d/obhod boot; fi
echo "Transition $target: boot returned"
) >&2
cat /root/lab/after-install
sha256sum /usr/bin/obhod-core | cut -d' ' -f1
"""


class Upgrade:
    def __init__(self, vm, pack, ext, arch, verified):
        self.log = vm.args.logs / "migration.json"
        self.slot = "A"
        self.steps = []
        self.offline = []
        self.cores = {"B": vm.binary}
        self.digests = {"B": vm.digests}
        root = vm.dir
        for dest in ("A", "B"):
            (root/dest).mkdir()
        for name in vm.digests:
            (root/name).rename(root/"B"/name)
        (root/"verify").rename(root/"B"/"verify")

        previous = vm.args.packages.parent / "old-packages"
        source = vm.args.packages.parent / "old-source"
        old = json.loads((previous/"packages.json").read_bytes())
        rows = [p for p in old if p["filename"].endswith(ext) and
                (p["profile"] == "client" or p["profile"] == vm.args.profile and p["arch"] == arch)]
        assert len(rows) == 3 and sum(p["profile"] == "client" for p in rows) == 2
        self.digests["A"] = {}
        for row in rows:
            src = verified(previous/row["filename"], row["packageSHA256"])
            shutil.copyfile(src, root/src.name)
            shutil.copyfile(src, root/"A"/src.name)
            self.digests["A"][src.name] = row["packageSHA256"]
            if row["profile"] != "client":
                self.cores["A"] = row["sha256"]
                verified(previous/"reference", row["sha256"])
        checks = [self.cores["A"] + "  /usr/bin/obhod-core"]
        # Use the baseline client files for A, with the same check as VM().
        with patch.object(pack, "ROOT", source):
            for pkg in ("luci-app-obhod", "obhod"):
                files = pack.source_files(pkg)
                assert len(files) > 2
                for name, (content, _) in files.items():
                    if name not in ("usr/share/obhod/version", "etc/config/obhod"):
                        checks.append(sha256(content).hexdigest()+"  /"+name)
        (root/"verify").write_text("\n".join(checks)+"\n")
        shutil.copyfile(root/"verify", root/"A"/"verify")
        script = root/"transition"
        script.write_text(TRANSITION)
        script.chmod(0o755)
        self.save()

    def save(self, passed=False):
        info = dict(result="PASS" if passed else "INCOMPLETE", cores=self.cores,
                    packages=self.digests, steps=self.steps, offline=self.offline)
        self.log.write_text(json.dumps(info, indent=2)+"\n")

    @staticmethod
    def snapshot(scenario, expected):
        scenario.idle()
        routed = scenario.probe(expected)
        status = routed["core"]
        data = scenario.sys.raw("read", "/etc/obhod/settings.json").encode()
        assert data and json.loads(data)["backend"] == "native"
        assert not scenario.direct.protected
        return dict(active=status["active"], pending=status.get("pending"),
                    reason=status.get("pendingRestart"), pid=status["pid"],
                    started=status["started"], route=routed["exit"],
                    settings=sha256(data).hexdigest(), protected=scenario.direct.protected)

    def switch(self, scenario, target, expected, pending):
        assert target != self.slot
        before = self.snapshot(scenario, expected)
        assert bool(before["pending"]) == pending
        step = dict(origin=self.slot, target=target, before=before)
        self.steps.append(step)
        self.save()
        enabled, installed = scenario.sys.raw("package"+target).strip().splitlines()
        assert enabled in ("0", "1")
        step["enabledAfterInstall"] = int(enabled)
        assert installed == self.cores[target], installed
        step["installed"] = installed
        scenario.active(before["pid"])
        after = self.snapshot(scenario, expected)
        step["after"] = after
        self.save()
        for k in ("active", "pending", "reason", "route", "settings"):
            assert before[k] == after[k], (k, before, after)
        assert before["pid"] != after["pid"]
        self.slot = target

    def while_disabled(self, scenario):
        def snapshot():
            state = scenario.idle()
            assert not state["running"] and not state["enabled"] and state["backend"] == "native"
            raw = scenario.sys.raw("read", "/etc/obhod/settings.json").encode()
            assert raw and json.loads(raw)["backend"] == "native"
            return sha256(raw).hexdigest()

        before = snapshot()
        for target in ("B", "A"):
            enabled, installed = scenario.sys.raw("package"+target).strip().splitlines()
            assert enabled == "0" and installed == self.cores[target] and snapshot() == before
            self.offline.append(dict(target=target, enabled=False, running=False,
                                     installed=installed, settings=before))
            self.save()

    def finish(self):
        assert len(self.offline) == 2
        assert [(step["origin"], step["target"]) for step in self.steps] == [
            ("A", "B"), ("B", "A"), ("A", "B")]
        self.save(True)
