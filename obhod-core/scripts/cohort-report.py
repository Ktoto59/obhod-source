#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check each release and raw receipt independently of the live test."""
from hashlib import sha256

from tun_records import main, records

PHASES = {
    "base": (0, 0, 0, 0), "before": (62, 0, 8, 3),
    "step-0": (64, 1, 62, 4), "step-1": (60, 1, 52, 4), "step-2": (56, 1, 48, 4),
    "step-3": (70, 1, 44, 4), "step-4": (80, 26, 40, 4), "step-5": (96, 1, 38, 4),
    "step-6": (84, 1, 36, 4), "step-7": (96, 2, 34, 4), "step-8": (92, 1, 32, 4),
    "retire-1": (89, 1, 29, 3), "retire-3": (65, 1, 5, 2), "retire-0": (62, 1, 2, 1),
    "retire-2": (60, 1, 0, 0), "closed": (0, 0, 0, 0),
}
PAYLOAD = sha256(bytes(range(256)) * 128 * 10).hexdigest()


def check(path, digest, pilot, _i, _reverse):
    totals = dict(tcp=138, udp=47, applied=4, usefulBytes=40*32768)
    select, trial = records(path, digest, pilot, "cohort-lab.py", totals)
    model, = select("model")
    bulk, = select("bulk")
    assert model["ingress"] == "tun"
    assert bulk["expected"] == PAYLOAD and bulk["digests"] == [PAYLOAD] * 4
    samples = select("sample")
    assert [s["phase"] for s in samples] == ["startup", *PHASES]
    assert [s["revision"] for s in samples] == [0, 0, 3] + [4]*14
    echoes = select("echo")
    assert [(r["step"], r["kept"]) for r in echoes] == list(enumerate(
        [64, 60, 56, 70, 80, 96, 84, 96, 92, 89, 65, 62, 60]))
    assert all(r["seq"]+1 == s["seq"] or r["seq"]+2 == s["seq"]
               for r, s in zip(echoes, samples[3:-1], strict=True))
    points = trial["points"]
    for s, c in zip(samples[1:], select("descriptors"), strict=True):
        phase = s["phase"]
        g = s["go"]
        assert (s["tcp"], s["udp"], s["old"], g["oldGenerations"]) == PHASES[phase]
        if not s["old"]:
            assert g["heldOutbounds"] == 0 and g["probeTimers"] == 1
        assert c["phase"] == phase and c["seq"] == s["seq"]+2
        assert sum(c["kinds"].values()) == c["total"]
        points[phase] = dict(fd=c["total"], sockets=c["kinds"]["socket"], rssKiB=s["proc"]["rss"]/1024,
                             pssKiB=s["pssKiB"], heap=g["heap"], held=g["heldOutbounds"], go=g["goroutines"])
    if points["base"]["fd"] != points["closed"]["fd"]:
        trial["investigate"].append("remaining_fd")
    return trial


if __name__ == "__main__":
    main(__doc__, check, {"rssKiB", "pssKiB", "heap"})
