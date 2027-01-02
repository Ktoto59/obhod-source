#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Check both Go variants on Linux, or prepare test executables for Windows.
set -eu
cd "$(dirname "$0")/.."
dest=${1:-../artifacts/native-core/validation}
mode=${2:-linux}
mkdir -p "$dest/$mode"
dir=$(cd "$dest/$mode";pwd)
full=with_utls,with_gvisor,with_quic,with_wireguard,with_awg
export GOTOOLCHAIN=local GOWORK=off
case "$mode" in
 linux)
    CGO_ENABLED=0 go vet ./...
    CGO_ENABLED=0 go vet -tags "$full" ./...
    CGO_ENABLED=0 go test -count=1 -v ./... >"$dir/minimal.log" 2>&1 || { tail -40 "$dir/minimal.log";exit 1; }
    CGO_ENABLED=0 go test -count=1 -v -tags "$full" ./... >"$dir/full.log" 2>&1 || { tail -40 "$dir/full.log";exit 1; }
    CGO_ENABLED=1 go test -race -count=1 -v -tags "$full" ./... >"$dir/race.log" 2>&1 || { tail -50 "$dir/race.log";exit 1; }
    for f in minimal full race;do printf '%s ' "$f";grep -c '^--- PASS:' "$dir/$f.log";done
    ;;
 windows-minimal|windows|windows-race)
    export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
    set -- -tags "$full"
    if [ "$mode" = windows-minimal ]; then
        set --
        go vet ./...
    elif [ "$mode" = windows-race ]; then
        export CC=${CC:-x86_64-w64-mingw32-gcc} CGO_ENABLED=1
        test -f "$("$CC" --print-file-name libsynchronization.a)" || { echo 'mingw-w64 >= 8 required';exit 1; }
        set -- "$@" -race
    else
        go vet ./...
        go vet -tags "$full" ./...
    fi
    # Do not execute a cross-compiled binary under WSL. Run the resulting
    # tests from Windows with test-windows.ps1.
    go test -c -o "$dir/" "$@" ./...
    # Windows may start consuming the suite as soon as its manifest appears.
    # Publish only the complete file, including on slower mounted volumes.
    (cd "$dir"
     list=$(mktemp .checksums.XXXXXX)
     trap 'rm -f "$list"' EXIT
     sha256sum ./*.test.exe > "$list"
     mv -f "$list" SHA256SUMS
     cat SHA256SUMS)
    ;;
 *) echo "Expected linux, windows-minimal, windows or windows-race" >&2;exit 1 ;;
esac
