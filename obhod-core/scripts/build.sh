#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(dirname "$0")/.."
out=${1:-../artifacts/native-core/build}
targets=${TARGETS:-"windows/amd64 linux/amd64 linux/arm64 linux/mipsle"}
export CGO_ENABLED=0 GOTOOLCHAIN=local
tags=${TAGS:-}
for target in $targets;do
 export GOOS=${target%/*} GOARCH=${target#*/}
 case "$GOARCH" in mipsle) export GOMIPS=softfloat;; amd64|arm64) unset GOMIPS;; *) exit 1;;esac
 dest="$out/$GOOS-$GOARCH";mkdir -p "$dest"
 binary=obhod-core;[ "$GOOS" != windows ] || binary=obhod-core.exe
 cp go.mod go.sum "$dest"
 go list -mod=readonly -m all > "$dest/modules.txt"
 go list -mod=readonly -tags "$tags" -deps -json ./cmd/obhod-core > "$dest/deps.json"
 gzip -nf "$dest/deps.json"
 go list -mod=readonly -tags "$tags" -deps ./cmd/obhod-core > "$dest/packages.txt"
 go build -mod=readonly -tags "$tags" -trimpath -buildvcs=false -ldflags="-s -w" -o "$dest/$binary" ./cmd/obhod-core > "$dest/build.log" 2>&1 || { cat "$dest/build.log";exit 1; }
 go version -m "$dest/$binary" > "$dest/version.txt"
 (cd "$dest";sha256sum "$binary" > SHA256SUMS;stat -c '%n %s' "$binary" | tee size.txt)
done
