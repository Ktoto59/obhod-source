#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify artifacts of the local, two-platform experiment. Reads no user state."""
import argparse
import hashlib
import importlib
import json
import re
from collections import Counter
from pathlib import Path
import delivery

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(condition, field):
    if not condition:
        raise ValueError(f"Missing or inconsistent evidence in {field}")

def test_logs(validation,read,check_sums):
    """Check output from the local test scripts, with seeds counted once per Go target."""
    def log(path):
        return read(path).decode("utf-8-sig").splitlines()
    def tests(path):
        lines=log(path)
        require("PASS" in lines and not any("FAIL" in s or "DATA RACE" in s or "SKIP:" in s for s in lines),path)
        return Counter(s.split()[2] for s in lines if s.startswith("--- PASS: "))
    counts={}
    linux={key:tests(validation/"linux"/(key+".log")) for key in ("minimal","full","race")}
    require(linux["full"]==linux["race"] and linux["full"].total()>=78 and linux["minimal"].total()>=70,"linux tests")
    for name in ("TestCommittedManifest","TestProbeAcrossRuleSaves","TestProbeCancelsRetiredGroup",
                 "TestProbeShutdown","TestProbeDeadlines"):
        require(linux["minimal"][name]==linux["full"][name]==1,name)
    counts["linux"]={k:v.total() for k,v in linux.items()}
    windows={}
    for folder in ("windows-minimal","windows","windows-race"):
        d=validation/folder
        check_sums(d)
        names=[s.split("  ./",1)[1].removesuffix(".test.exe") for s in log(d/"SHA256SUMS")]
        windows[folder]={name:tests(d/(name+".log")) for name in names}
        require(len(names)==len(windows[folder])>=13,folder)
        counts[folder]=sum(v.total() for v in windows[folder].values())
    require(counts["windows-minimal"]>=66 and counts["windows-race"]>=74 and windows["windows"]=={
        name:v+v for name,v in windows["windows-race"].items()},"two Windows passes")
    for folder in ("windows-minimal","windows-race"):
        suites=windows[folder]
        require(suites["persist"]["TestReplaceDuringRead"]==suites["control"]["TestCommittedManifest"]==
                suites["core"]["TestProbeAcrossRuleSaves"]==1,folder)
    counts["fuzz"]={}
    for label in ("config-Parse","config-SchemaView","control-Inotify","core-Index","proxy-SocksDatagram",
                  "ruleset-SRS","transport-GRPC","vision-VisionFrames"):
        path=validation/"fuzz"/(label+".log")
        lines=log(path)
        samples=re.findall(r"execs: (\d+)", "\n".join(lines))
        require("PASS" in lines and samples and int(samples[-1])>0 and not any("FAIL" in l for l in lines),path)
        counts["fuzz"][label]=int(samples[-1])
    perf=log(validation/"list-bench.log")
    labels=Counter(m[1] for line in perf if (m:=re.match(r"BenchmarkList/(.+?)-\d+\s+\d+\s+",line)))
    cases=["read","strictJSON","prepare"]
    cases.extend(style+"/"+action for style in ("sing","native")
                 for action in ("build","sub.x058897.bench.test","x050000.bench.test","missing.other.example"))
    require("PASS" in perf and all(labels[label]==3 for label in cases),"list comparison")
    counts["listBench"]=dict(labels)
    raw=log(validation/"clients-archive.log")
    summary=dict((m[1],int(m[2])) for s in raw if (m:=re.search(r"\b(tests|pass|fail|cancelled|skipped|todo) (\d+)$",s)))
    skipped=[s for s in raw if "# SKIP" in s]
    require(summary.get("pass",0)>=123 and summary["tests"]==summary["pass"]+summary["skipped"] and
            not any(summary[k] for k in ("fail","cancelled","todo")) and len(skipped)==summary["skipped"]==2
            and all("DoH" in s for s in skipped),"client tests")
    counts["clients"]=summary
    for name in ("Native restores the whole local list batch","Native recovers interrupted list replacements",
                 "FakeIP keeps TCP/UDP", "selected IP supports server-first TCP", "router keeps a delayed domain"):
        require(any(name in line and "# SKIP" not in line for line in raw),name)
    ui=[json.loads(s.split(" ",1)[1]) for s in log(validation/"ui-archive.log") if s.startswith("UI_TEST_RESULT ")]
    require(len(ui)==1 and len(ui[0])>=44 and all(v is True for v in ui[0].values()),"Electron UI")
    counts["ui"]=len(ui[0])
    verification=log(validation/"verify-archive.log")
    require(any(s.startswith("Verified packaged application, sing-box, Native full and proxy, IPC and license texts.")
                for s in verification),"packaged application")
    require(any(s.startswith("Verified production dependencies in app.asar: ") for s in verification),
            "packaged dependencies")
    return counts

def examine(root, extra, extended=False, packaged=False, tests=False):
    observed = {}
    result = {}
    def read(path):
        data=path.read_bytes()
        observed[path.relative_to(root).as_posix()]=sha(data)
        return data
    def obj(path):
        return json.loads(read(path))
    def check_sums(directory):
        entries=read(directory/"SHA256SUMS").decode().splitlines()
        require(entries,directory)
        for line in entries:
            expected,name=line.split("  ",1)
            target=(directory/name).resolve()
            require(target.is_relative_to(directory.resolve()),name)
            h=hashlib.sha256()
            with target.open("rb") as stream:
                for block in iter(lambda:stream.read(1<<20),b""):
                    h.update(block)
            require(h.hexdigest()==expected,name)

    final=root/"final"
    packages=root/"packages"
    if tests:
        result["tests"]=test_logs(root/"validation",read,check_sums)
    if packaged:
        contents=read(packages/"SHA256SUMS")
        require(contents==delivery.manifest(packages),"delivery")
        check_sums(packages/"lab")
        result["delivery"]=dict(files=len(contents.splitlines()),sha256=sha(contents))
    for folder in (packages/"openwrt",packages/"windows"):
        check_sums(folder)
    binaries={}
    for line in read(final/"manifest.txt").decode().splitlines():
        pair,exe,size,digest=line.split()
        sub=final/pair
        binary=read(sub/exe)
        require(len(binary)==int(size) and digest==sha(binary),pair)
        require(b"CGO_ENABLED=0" in read(sub/"version.txt") and not read(sub/"forbidden.txt"),pair)
        binaries[pair]=digest
    require(len(binaries)==16,"binary matrix")
    index=obj(packages/"openwrt/packages.json")
    maps={"mipsle":"mipsel_24kc","arm64":"aarch64_generic","amd64":"x86_64"}
    cpu={v:k for k,v in maps.items()}
    cpu["aarch64_cortex-a53"]="arm64"
    require(len(index)==len({p["filename"] for p in index})==20,"package count")
    for release in ("24.10","25.12"):
        subset=[p for p in index if p["release"]==release]
        for profile in ("router","full"):
            require({p["arch"] for p in subset if p["profile"]==profile}==set(cpu),profile+" "+release)
        require(sum(p["profile"]=="client" and p["arch"]=="all" for p in subset)==2,release)
    for p in index:
        if p['profile']!="client":
            require(p["sha256"]==binaries[p["profile"]+"/linux-"+cpu[p["arch"]]],p["filename"])
        require(p["packageSHA256"]==sha(read(packages/"openwrt"/p["filename"])),p["filename"])
    app=packages/"windows/win-unpacked/resources/runtime/obhod-core.exe"
    require(sha(read(app))==binaries["full/windows-amd64"],app)
    proxy=app.with_name("obhod-core-proxy.exe")
    require(sha(read(proxy))==binaries["router/windows-amd64"],proxy)
    result["binaries"]=len(binaries)
    result["packagesOpenWrt"]=len(index)
    stream=sha(bytes(range(256))*8192)
    win_stream=sha(b"".join(bytes([k])*8192 for k in range(256)))
    combinations=None
    def accept(path,digest):
        a=obj(path)
        require(a["binary"]==digest,path)
        require(a["result"]=="PASS" and a["sha256"]==stream and a["blockedReceiverHits"]==0 and
                a["switched"]["oldFlows"]==2 and a["revocation"]["result"]=="PASS" and
                a["revocation"]["survivingBFlows"]==2 and a["revocation"]["blockedReceiverHits"]==0,path)
        return a
    def protocols(path,digest,server,variants=False):
        nonlocal combinations
        suite=obj(path)
        require(suite["native"]==digest and suite["serverSha256"]==server and suite["status"]=="PASS",path)
        cases=suite["cases"]
        names=[c["name"] for c in cases]
        if variants:
            require(names==["vless-"+suffix+fp for fp in ("chrome","firefox","ios","safari","edge","android","360","qq")
                           for suffix in ("","vision-")],path)
        else:
            if combinations is None:
                combinations=names
            require(names==combinations and len(names)==len(set(names))==49,path)
        for c in cases:
            events=c["events"]
            tcp=[s for s in events if s.endswith("-tcp")]
            udp=[s for s in events if s.endswith("-udp")]
            expected=[] if c["name"] in ("http-auth","https-auth") else ["A-udp","A-udp","B-udp"]
            require(c["status"]=="PASS" and c["sha256"]==stream and c["oldFlows"]>=1 and c["invalidAuth"]
                    and tcp[0]=="A-tcp" and tcp[1:]==["B-tcp"]*(len(tcp)-1) and len(tcp)>=3 and udp==expected
                    and len(tcp)+len(udp)==len(events),path.name+" "+c["name"])
        return suite
    for platform in ("windows","linux"):
        for profile in ("minimal","full"):
            path=final/profile/(platform+".json")
            accept(path,binaries[profile+"/"+platform+"-amd64"])
        path=final/"full"/("dns-"+platform+".json")
        dns=obj(path)
        require(dns["binary"]==binaries["full/"+platform+"-amd64"],path)
        require(dns["result"]=="PASS" and dns["tcpClosed"]==12 and dns["unprotectedLoopbackPackets"]==0,path)
        path=final/"full"/("protocols-"+platform+".json")
        peer=root/"baseline"/("sing-box-"+platform+"-amd64-lite"+(".exe" if platform=="windows" else ""))
        suite=protocols(path,binaries["full/"+platform+"-amd64"],sha(read(peer)))
        result[platform+"Protocols"]=len(suite["cases"])
        if extended:
            path=final/"full"/("udp-lifetime-"+platform+".json")
            udp=obj(path)
            require(udp["binary"]==suite["native"] and udp["result"]=="PASS" and udp["sameSource"] is True
                    and udp["platform"].lower().startswith(platform+"-") and udp["pid"]>0,path)
            require([s["old"] for s in udp["samples"]]==[3,2,2,1,0] and udp["samples"][-1]["udp"]==0,path)
            t=[s["at"] for s in udp["samples"]]
            require(t==sorted(t) and 5<=udp["refreshedAt"]<=7 and 8<=t[0]<10<t[1]<13 and
                    8<=t[2]-udp["refreshedAt"]<10<t[3]-udp["refreshedAt"]<13,path)
            d1,d2,stun=["127.0.0.1",53],["127.0.0.2",53],["127.0.0.1",3478]
            require(udp["events"]==[[e,d,i==4] for i,(e,d) in enumerate(
                    zip("AAABABBA",[d1,d2,stun,d1,d1,d2,d1,stun]))],path)
            result[platform+"UdpExpiry"]=True
            path=final/"full"/("demo-"+platform+".json")
            demo=obj(path)
            require(demo["binary"]==suite["native"] and demo["result"]=="PASS" and
                    [(o["generation"],o["exit"],o["active"]) for o in demo["observations"]]==[
                        (1,"A","lab-a"),(1,"A","lab-a"),(2,"B","lab-b"),(3,"A","lab-undo")],path)
            tls=protocols(final/"full"/("tls-"+platform+".json"),suite["native"],suite["serverSha256"],True)
            result[platform+"TLS"]=len(tls["cases"])
        probes=obj(root/"validation"/("probe-"+platform+".json"))
        run=probes["runs"]["native-full"]
        labels=["A","B"]+["N%02d"%k for k in range(2,50)]
        require(run["binary"]==binaries["full/"+platform+"-amd64"] and
                probes["nodes"]==50 and probes["interval"]=="5m" and run["result"]=="PASS" and
                len(run["timesSec"])==100 and 294<run["timesSec"][50]<310 and
                sorted(run["labels"][:50])==sorted(run["labels"][50:])==labels and
                run["points"][-1]["generation"]==21 and run["points"][-1]["go"]["probeTimers"]==1,
                platform+" probes")
        result[platform+"ProbeIntervalSec"]=run["timesSec"][50]
        path=final/("resources-long-windows.json" if platform=="windows" else "resources-linux.json")
        resources=obj(path)
        require(resources["binary"]==binaries["full/"+platform+"-amd64"] and
                resources["result"]=="PASS" and resources["sha256"]==stream and
                resources["idle"]["generation"]>=10001 and
                resources["idle"]["old"]==resources["idle"]["go"]["oldGenerations"]==0 and
                resources["idle"]["go"]["heldOutbounds"]==0,path)
        result[platform+"Applies"]=resources["idle"]["generation"]-1
    pressure=obj(final/"pressure.json")
    require(pressure["binary"]==binaries["full/linux-amd64"] and pressure["sha256"]==stream and
            pressure["refused"]["code"]=="resource_limit" and pressure["result"]=="PASS" and
            int(pressure["events"]["oom"])==int(pressure["events"]["oom_kill"])==0,"memory refusal")
    for mode,profile in [("system","router"),("mixed","full"),("gvisor","full")]:
        tun=obj(final/(mode+".json"))
        require(tun["result"]=="PASS" and tun["mode"]==mode and tun["sha256"]==stream and
                tun["binary"]==binaries[profile+"/linux-amd64"] and tun["running"]==tun["changed"] and
                tun["before"]==tun["after"],mode)
        result["tun-"+mode]=tun["ifindex"]
    wan=obj(final/"wan.json")
    require(wan["binary"]==binaries["router/linux-amd64"],"WAN binary")
    require(wan["result"]=="PASS" and wan["foreignRulePreserved"] and wan["rejectedForeignRecovery"] and
            wan["wan"]["dns4"]==wan["wan"]["dns6"]==0 and wan["wan"]["control"]>0,"WAN")
    if extended:
        for profile in ("router","full"):
            path=final/f"webrtc-{profile}.json"
            rtc=obj(path)
            require(rtc["result"]=="PASS" and rtc["binary"]==binaries[profile+"/linux-amd64"]
                    and rtc["pid"]>0 and rtc["started"] and rtc["ifindex"]>1 and rtc["wanControl"]==1,path)
            require([r["active"] for r in rtc["rows"]]==["a","b","offline","restored"],path)
            for rev,(r,label) in enumerate(zip(rtc["rows"],["A","B",None,"B"]),1):
                addr={"A":"192.0.2.7","B":"192.0.2.8"}.get(label)
                require(r["version"] and r["generation"]==rev and r["requests"]>0 and r["wan"]==0
                        and set(r["exits"])==({label} if label else set())
                        and r["candidates"]==([["udp",addr,49000]] if addr else []),path)
            result[profile+"WebRTC"]=rtc["rows"][0]["version"]
    for profile,flavor,target in (("windows-ui","full","full"),("windows-proxy-ui","proxy","router")):
        ui=obj(final/"full"/(profile+".json"))
        require(ui["flavor"]==flavor and ui["binary"]==binaries[target+"/windows-amd64"] and ui["result"]=="PASS",profile)
        for tag in ("download","backgroundDownload"):
            require(ui[tag]["bytes"]==2097152 and ui[tag]["sha256"]==win_stream,tag)
        require(ui["rawConflict"] and ui["cliAndTray"] and ui["restartRollback"] and ui["reason"],profile)
        require(ui["lists"]["samePath"] and ui["lists"]["malformedRejected"],profile)
        require(ui["after"]["oldFlows"]>=1 and ui["refreshed"]["oldFlows"]>=1,profile)
        require(len({(ui[k]["pid"],ui[k]["started"]) for k in ("before","after","refreshed")})==1,profile)
        data=[(e["label"],e["resource"]) for e in ui["seen"]]
        require(all(item in data for item in [("A","/large"),("B","/new"),("B","/after-error"),("B","/large"),("A","/rotated")]),profile)
        require(ui.get("legacyTraffic") if profile=="windows-ui" else ui["proxy"].startswith("mock"),profile)
        result[profile]=dict(pid=ui["before"]["pid"],started=ui["before"]["started"],sha256=win_stream)
    records=[]
    for profile,sub in [("router","validation"),("full","validation-full")]:
        if profile=="full" and not extra:
            continue
        for arch,package in maps.items():
            for version in ("24.10.4","25.12.6"):
                path=root/sub/f"vm-luci-{arch}-{version}.json"
                report=obj(path)
                m=report["vm"]
                require(report["version"]==version and m["arch"]==arch and len(m["boots"])==2,path)
                require(m["coreSHA"]==binaries[profile+"/linux-"+arch],path)
                files={Path(p["filename"]).name:p["packageSHA256"] for p in index
                       if version.startswith(p["release"]+".") and p["profile"] in ("client",profile)
                       and p["arch"] in ("all",package)}
                require(len(files)==3 and files==m["packages"],path)
                if extended and profile=="router" and version=="25.12.6":
                    guest=root/sub/f"guest-{arch}-{version}-protocols.json"
                    g=protocols(guest,m["coreSHA"],observed["baseline/sing-box-linux-amd64-lite"])
                    require(g["arch"]==arch and g["version"]==version and g["packages"]==files and
                            g["ramMiB"]==m["ramMiB"] and g["kernelSHA"]==m["kernelSHA"] and
                            len(g["boots"])==1,guest)
                    for ix,case in enumerate(g["cases"]):
                        require(case["generation"]==4 and case["watch"]==(ix==0) and
                                case["udp"]==(case["name"] not in ("http-auth","https-auth")),guest)
                    result["guest-"+arch]=len(g["cases"])
                    bench=root/sub/f"guest-{arch}-{version}-stand.json"
                    local=obj(bench)
                    require(local["result"]=="PASS" and local["binary"]==m["coreSHA"] and
                            local["arch"]==arch and local["version"]==version and local["packages"]==files and
                            local["checkSHA"]==sha(read(packages/"lab"/("obhod-router-check-"+arch))) and
                            local["scope"]=="loopback" and local["size"]==2097152 and local["sha256"]==stream and
                            local["direct"]==0 and local["oldFlows"]>=1 and local["generation"]==3 and
                            local["events"]==["A/large","B/new","B/rejected","A/rollback"] and
                            local["rejected"]=="$.rules[0].target",bench)
                    result["stand-"+arch]=local["checkSHA"]
                for tag in ("legacyTraffic","restartRollback","restored","offlineSave","activity","noop","staleBackend",
                            "journalRetired","stoppedAfterCrash","rejected","missing"):
                    require(report[tag],path.name+" "+tag)
                require(report["result"]=="PASS" and report["rawConflict"]["code"]=="conflict",path)
                require(report["directDNS"]["protected"]==0 and report["directDNS"]["unprotected"]>0 and
                        report["directDNS"]["lanIPv4"] and report["directDNS"]["lanIPv6"],path)
                for tag in ("download","background"):
                    require(report[tag]["size"]==2097152 and report[tag]["sha256"]==stream,path)
                    if extended:
                        require(0<report[tag]["heldSeconds"]<240,path)
                probes=report["probes"]
                # Every lock refusal before the stale revision check causes
                # a fresh B request. These extra requests must stay in gen 2.
                busy=report.get("busyRejections",0)
                require(type(busy) is int and 0<=busy<=2 and "изменился" in report["stale"],path)
                exits="ABB"+"B"*busy+"BBABABBBBAA"
                gens=[1,2,2]+[2]*busy+[3,3,4,5,6,7,7,1,1,1,1]
                require([x["exit"] for x in probes]==list(exits) and
                        [x["core"]["generation"] for x in probes]==gens,path)
                require(probes[1]["core"]["oldFlows"]>=1 and probes[5+busy]["core"]["oldFlows"]>=1,path)
                same={(x["core"]["pid"],x["core"]["started"],x["ifindex"]) for x in probes[:10+busy]}
                require(len(same)==1 and m["wanCycle"] and m["firewallRestart"] and m["firewallContention"],path)
                require(m["respawnContention"]["heldSeconds"]>=5 and m["respawnContention"]["ifindex"]>0,path)
                require(m["crashStopReply"] in ("lost","confirmed"),path)
                require(m["dnsJail"]["stale"]!=m["dnsJail"]["restored"] and m["dnsJail"]["boot"]>1,path)
                pid,start,ifindex=same.pop()
                fw=m["firewallOnly"]
                require(fw["pid"]==pid and fw["ifindex"]==ifindex and fw["exit"]=="B"
                        and all(isinstance(fw[k],int) and fw[k]>=0 for k in ("restartMs","reloadWithWriterMs")),path)
                require(m["disabledRecovery"] and m["liveRecovery"]==dict(waitedForApply=True,coalesced=True,
                        observed="firewall_failed",result="reconciled",pid=pid,ifindex=ifindex),path)
                records.append(dict(arch=arch,version=version,profile=profile,pid=pid,started=start,
                                    ifindex=ifindex,sha256=stream,ramMiB=m["ramMiB"]))
    result["vm"]=records
    if extended:
        import tempfile
        memory=importlib.import_module("vm-bench")
        folder=root/"validation/vm-bench"
        check_sums(folder)
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)/"fixtures"
            directory.mkdir()
            fixtures=memory.Fixtures(Path(tmp)).write(directory,"10.12.0.2")
            expected_files={"fixtures/"+p.name:sha(p.read_bytes()) for p in directory.iterdir()}
        result["guestMemory"]={}
        for arch in maps:
            path=folder/(arch+".json")
            run=obj(path)
            expected_files["vmbench"]=sha(read(folder/("measure-"+arch)))
            expected_files["sing-box"]=sha(read(root/"baseline"/("sing-box-linux-"+arch+"-lite")))
            pkgs={Path(p["filename"]).name:p["packageSHA256"] for p in index
                  if p["release"]=="25.12" and (p["profile"]=="client" or
                     p["profile"]=="router" and p["arch"]==maps[arch])}
            require(run["packages"]==pkgs and run["hashes"]==expected_files and run["lists"]==fixtures
                    and run["binary"]==binaries["router/linux-"+arch] and run["arch"]==arch
                    and run["version"]=="25.12.6" and run["ramMiB"]==(128 if arch=="mipsle" else 192)
                    and run["restored"] is True and [t["engine"] for t in run["trials"]]==memory.ORDER,path)
            for trial in run["trials"]:
                checked=memory.check_trial(trial)
                require(all(trial[k]==v for k,v in checked.items()),path)
                if trial["engine"]=="native":
                    require(trial["result"]==trial["checks"]=="PASS",path)
            failed=sum(t["result"]!="PASS" or t["checks"]!="PASS" for t in run["trials"])
            require(run["result"]==("FAIL" if failed else "PASS"),path)
            result["guestMemory"][arch]=dict(trials=len(run["trials"]),failed=failed)
        threadlog=final/"resources-threads-windows.json"
        trace=obj(threadlog)
        require(trace["binary"]==binaries["full/windows-amd64"] and trace["result"]=="PASS" and
                trace["sha256"]==stream and trace["idle"]["generation"]>=30001 and
                trace["idle"]["old"]==trace["idle"]["go"]["oldGenerations"]==trace["idle"]["go"]["heldOutbounds"]==0 and
                trace["idle"]["go"]["probeTimers"]==1 and trace["idle"]["threads"]>0,threadlog)
        result["windowsExtendedApplies"]=trace["idle"]["generation"]-1
        other=sha(read(root/"baseline/wire-peer"))
        for arch in ("amd64","arm64","mipsle"):
            path=final/"full"/("wire-"+arch+".json")
            w=obj(path)
            require(w["binary"]==binaries["full/linux-"+arch] and w["reference"]==other and
                    w["result"]=="PASS" and [t["name"] for t in w["cases"]]==["wireguard","awg"],path)
            for c in w["cases"]:
                require(c["result"]=="PASS" and c["oldFlows"]>=3 and c["sha256"]==stream
                        and c["samePeer"]=="restart_required" and c["rotatedPeer"]=="applied"
                        and c["tcp"]==c["udp"]==["ipv4","ipv6"]
                        and [s for s in c["events"] if s.endswith("-tcp")]==["A-tcp"]*3+["B-tcp"]*2
                        and [s for s in c["events"] if s.endswith("-udp")]==["A-udp"]*3+["B-udp","A-udp","B-udp"],path)
            result["wire-"+arch]=len(w["cases"])
        emulated={}
        for arch in ("arm64","mipsle"):
            version=read(final/"emulator8"/(arch+".version")).decode().splitlines()[0]
            tls=protocols(final/"full"/("tls-"+arch+".json"),binaries["full/linux-"+arch],
                          observed["baseline/sing-box-linux-amd64-lite"],True)
            require(tls["arch"]==arch and tls["emulator"]==version,arch+" TLS")
            result[arch+"TLS"]=len(tls["cases"])
            for profile in ("router","full"):
                name=arch+"-"+profile
                digest=binaries[profile+"/linux-"+arch]
                a=accept(final/"emulator8"/(name+"-accept.json"),digest)
                suite=protocols(final/"emulator8"/(name+"-protocols.json"),digest,
                                observed["baseline/sing-box-linux-amd64-lite"])
                require(suite["arch"]==arch and a["emulator"]==suite["emulator"]==version,name)
                emulated[name]=dict(emulator=version,cases=len(suite["cases"]))
        result["emulated"]=emulated
    summary=obj(root/"measurements/summary.json")
    bench=importlib.import_module("bench-report")
    require(summary==bench.collect(root/"measurements"),"summary")
    rendered=read(root/"measurements/REPORT.md").decode("utf8").replace("\r\n","\n")
    require(rendered==bench.markdown(summary),"benchmark report")
    refs={
        "windows":{"alpha":root/"baseline/alpha-windows-lite.exe",
                   "stable":root/"baseline/sing-box-windows-amd64-lite.exe",
                   "shipped":app.with_name("sing-box.exe")},
        "linux":{"alpha":root/"baseline/alpha-linux","stable":root/"baseline/sing-box-linux-amd64-lite"}}
    expected={(p,name):sha(read(exe)) for p,compared in refs.items() for name,exe in compared.items()}
    result["probeWaves"]={}
    for system in ("windows","linux"):
        path=root/"validation"/("probe-"+system+".json")
        runs=obj(path)["runs"]
        require(set(runs)==set(refs[system])|{"native-full"},path)
        for name,run in runs.items():
            if name!="native-full":
                require(run["binary"]==expected[system,name],path)
            times,nodes=run["timesSec"],run["labels"]
            require(run["result"] in ("PASS","FAIL") and len(times)==len(nodes)
                    and times==sorted(times) and set(nodes).issubset(labels),path)
            ok=(not run["failure"] and len(times)==100 and times[0]==0 and times[49]<=8
                and 294<times[50]<310 and times[99]-times[50]<8
                and sorted(nodes[:50])==sorted(nodes[50:])==labels)
            require(run["result"]==("PASS" if ok else "FAIL"),path)
            result["probeWaves"][system+"/"+name]=dict(outcome=run["result"],
                first=len(set(nodes[:50])),second=len(set(nodes[50:])),
                startsAt=times[50] if len(times)>50 else None)
        if extended:
            follow=root/"validation"/("triple-"+system+".json")
            again=obj(follow)
            require(again["waves"]==3 and again["interval"]=="5m" and again["nodes"]==50
                    and set(again["runs"])==set(runs),follow)
            for name,run in again["runs"].items():
                times,nodes=run["timesSec"],run["labels"]
                require(run["binary"]==runs[name]["binary"] and len(times)==len(nodes)
                        and times==sorted(times) and set(nodes).issubset(labels),follow)
                waves=[[] for _ in range(3)]
                for t,node in zip(times,nodes):
                    number=round(t/300)
                    require(0<=number<3,follow)
                    waves[number].append(node)
                passed=(not run["failure"] and len(times)==150 and times[0]==0 and times[49]<=8
                        and all(sorted(w)==labels for w in waves) and all(
                            300*i-6<times[50*i]<300*i+10 and times[50*i+49]-times[50*i]<8
                            for i in range(3)))
                if name=="native-full":
                    require(passed and len(run["points"])==3 and not run["early"]
                            and len({p["pid"] for p in run["points"]})==1 and
                            all(p["generation"]==21 and p["go"]["probeTimers"]==1
                                for p in run["points"][1:]),follow)
                require(run["result"]==("PASS" if passed else "FAIL"),follow)
                result["probeWaves"][system+"/"+name]["followup"]=dict(
                    outcome=run["result"], counts=[len(set(w)) for w in waves],
                    recovered=len((set(waves[0])-set(waves[1]))&set(waves[2])),
                    notSeenAfterStart=len(set(waves[0])-set(waves[1])-set(waves[2])))
    for p in ("windows","linux"):
        for profile in ("standard","full"):
            expected[p,"native-"+profile]=binaries[profile+"/"+p+"-amd64"]
    require(len(summary["groups"])==len(expected),"series count")
    partials=[]
    for group in summary["groups"]:
        pair=group["system"],group["profile"]
        require(group["sha256"]==expected.pop(pair) and len(group["complete"])>=3,str(pair))
        for entry in group["outcomes"]:
            if entry["path"] not in group["complete"]:
                require(entry["result"]=="FAIL" and not group["profile"].startswith("native-"),entry["path"])
                partials.append(entry["path"])
    require(not expected,"missing series")
    result["measurements"]=dict(raw=len(summary["raw"]),incomplete=partials)
    for name,digest in summary["raw"].items():
        path=root/"measurements"/name
        require(path.resolve().is_relative_to((root/"measurements").resolve()) and sha(read(path))==digest,name)
    for platform in ("linux","windows"):
        for profile in ("standard","full"):
            for trial in range(1,4):
                path=root/"measurements"/platform/f"native-{profile}-{trial}.json"
                b=obj(path)
                require(b["sha256"]==binaries[profile+"/"+platform+"-amd64"],path)
                require(b["result"]==b["firstRoute"]==b["continuity"]=="PASS" and b["updates"]["changes"]>=100,path)
    return dict(result="PASS",scope="local proxy, isolated Linux, OpenWrt guests",checks=result,
                notRun=["Windows driver","Windows registry","physical routers"],inputs=observed)

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root",type=Path)
    cli.add_argument("--full-vms",action="store_true")
    cli.add_argument("--extended",action="store_true",help="check QEMU user and guest protocol exchanges")
    cli.add_argument("--packaged",action="store_true",help="check complete delivery including sources")
    cli.add_argument("--test-logs",action="store_true",help="also require local Go, race, fuzz and client logs")
    args=cli.parse_args()
    print(json.dumps(examine(args.root.resolve(),args.full_vms,args.extended,args.packaged,args.test_logs),indent=2))
