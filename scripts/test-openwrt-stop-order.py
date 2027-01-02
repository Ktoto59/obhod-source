#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A user stop and the periodic list check, in disposable OpenWrt roots."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import runpy
import unittest

Audit = runpy.run_path(str(Path(__file__).with_name("test-openwrt-audit.py")))["Audit"]


class StopOrder(unittest.TestCase):
    def setUp(self):
        self.audit = a = Audit()
        a.manager = manager
        self.addCleanup(a.doCleanups)
        a.setUp()
        a.write("bin/ubus", '#!/bin/sh\nprintf "%s" "$4" > /tmp/launch.json\n')
        self.control = (a.lab / "usr/libexec/obhod/control").read_text()
        a.write("usr/libexec/obhod/control", """#!/bin/sh
[ "$1" = stop ] && [ ! -d /var/lock/obhod-job.lock ] || exit 1
printf 'stop\\n' >> /tmp/calls
""")
        self.calls = a.lab / "tmp/calls"
        self.launch = a.lab / "tmp/launch.json"

    def begin(self, action="native-lists", scheduled=True):
        cmd = ["/usr/libexec/obhod/job", "start", action]
        if scheduled:
            cmd.append("scheduled")
        r = self.audit.run_in(*cmd)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.command()[2], action)
        return self.command()[3]

    def command(self):
        launch = json.loads(self.launch.read_text())
        return launch["instances"]["task"]["command"]

    def claim(self, token):
        r = self.audit.op("claim", "job", token, os.getpid())
        self.assertEqual(r.returncode, 0, r.stderr)

    def finish(self, token):
        r = self.audit.op("release", "job", token, os.getpid(), "done", "Done")
        self.assertEqual(r.returncode, 0, r.stderr)

    def prepare_service(self):
        a = self.audit
        a.write("usr/libexec/obhod/control", self.control)
        a.write("etc/obhod/settings.json", '{"backend":"native"}')
        a.write("etc/config/obhod", "config obhod 'main'\n\toption enabled '1'\n")
        a.write("var/run/obhod/ready", "yes\n")
        a.write("var/run/obhod/run-pid", "998381\n")
        for target in ("etc/init.d/obhod", "usr/libexec/obhod/native", "usr/libexec/obhod/dns"):
            a.write(target, """#!/bin/sh
[ ! -d /var/lock/obhod-job.lock ] || exit 1
[ -f /var/lock/obhod-apply.lock/lease ] || exit 1
echo "$1" >> /tmp/calls
""")

    def service(self, action):
        return self.audit.run_in("/usr/libexec/obhod/control", "service", action)

    def check_scheduled_service(self, action, expected):
        self.prepare_service()
        token = self.begin()
        self.claim(token)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            request = pool.submit(self.service, action)
            try:
                with self.assertRaises(concurrent.futures.TimeoutError):
                    request.result(timeout=.25)
                self.assertFalse(self.calls.exists())
            finally:
                self.finish(token)
            response = request.result(timeout=5)
            self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), expected)

    def test_service_reload_waits_for_scheduled_check(self):
        self.check_scheduled_service("reload", ["reload", "guard"])

    def test_service_stop_waits_for_scheduled_check(self):
        self.check_scheduled_service("stop", ["restore", "stop", "restore"])

    def test_service_rejects_manual_writer(self):
        self.prepare_service()
        token = self.begin(scheduled=False)
        self.claim(token)
        for action in ("reload", "stop"):
            self.assertNotEqual(self.service(action).returncode, 0)
        self.finish(token)
        self.assertFalse(self.calls.exists())

    def test_service_unchanged_without_contention(self):
        self.prepare_service()
        for action in ("reload", "stop", "reload"):
            r = self.service(action)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["reload", "guard", "restore", "stop", "restore"])

    def test_stop_while_scheduled_launch_pending(self):
        token = self.begin()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            stop = pool.submit(self.audit.rpc, "stop")
            try:
                with self.assertRaises(concurrent.futures.TimeoutError):
                    stop.result(timeout=.25)
                self.assertFalse(self.calls.exists())
                self.claim(token)
            finally:
                self.finish(token)
            self.assertTrue(stop.result(timeout=5)["ok"])
        self.assertEqual(self.calls.read_text(), "stop\n")

    def test_ui_stop_while_scheduled_list_check_runs(self):
        token = self.begin()
        self.claim(token)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            stop = pool.submit(self.audit.rpc, "service", {"action": "stop"})
            try:
                with self.assertRaises(concurrent.futures.TimeoutError):
                    stop.result(timeout=.25)
                self.assertEqual(self.command()[3], token)
            finally:
                self.finish(token)
            self.assertTrue(stop.result(timeout=5)["ok"])
        new = self.command()
        self.assertEqual(new[2], "stop")
        self.assertNotEqual(new[3], token)
        self.assertNotEqual(self.audit.op("claim", "job", token, os.getpid()).returncode, 0)
        self.claim(new[3])
        self.finish(new[3])

    def test_manual_and_unrelated_operations_still_conflict(self):
        for action, scheduled in [("native-lists", False), ("subscription-refresh", True),
                                  ("diagnostics", False), ("native-rollback", False)]:
            token = self.begin(action, scheduled)
            self.claim(token)
            self.assertFalse(self.audit.rpc("stop")["ok"])
            self.assertFalse(self.audit.rpc("service", {"action": "stop"})["ok"])
            self.assertFalse(self.calls.exists())
            self.assertEqual(self.command()[3], token)
            self.finish(token)
        key = self.audit.acquire("apply")
        self.assertFalse(self.audit.rpc("stop")["ok"])
        self.assertFalse(self.audit.rpc("service", {"action": "stop"})["ok"])
        self.assertEqual(self.audit.op("release", "apply", key, os.getpid()).returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_no_deferred_stop_after_explicit_rejection(self):
        token = self.begin()
        self.claim(token)
        self.assertFalse(self.audit.rpc("start")["ok"])
        self.assertFalse(self.audit.rpc("service", {"action": "restart"})["ok"])
        self.assertFalse(self.audit.rpc("stop")["ok"])
        self.assertEqual(self.command()[3], token)
        self.finish(token)
        self.assertFalse(self.calls.exists())
        self.assertTrue(self.audit.rpc("stop")["ok"])
        self.assertEqual(self.calls.read_text(), "stop\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("manager", choices=["apk", "opkg"])
    manager = ap.parse_args().manager
    if os.getpid() != 1:
        raise SystemExit("use the isolated Linux PID namespace from REPRODUCE.md")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(StopOrder)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    if outcome.testsRun != 8 or outcome.skipped or not outcome.wasSuccessful():
        raise SystemExit(1)
