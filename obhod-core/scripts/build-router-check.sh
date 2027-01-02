#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Optional standalone loopback test. The installed client never invokes this.
set -eu
cd "$(dirname "$0")/.."
out=${1:?Pass the output directory}
mkdir -p "$out"
out=$(cd "$out"; pwd)
case "$(go version)" in "go version go1.26.10 "*) ;; *) echo "Use Go 1.26.10" >&2; exit 1;; esac
export CGO_ENABLED=0 GOOS=linux GOMIPS=softfloat
for arch in amd64 arm64 mipsle; do
    export GOARCH="$arch"
    go vet -tags native_bench ./scripts/routercheck
    file="obhod-router-check-$arch"
    go build -tags native_bench -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/$file" ./scripts/routercheck
    (cd "$out"; go version -m "$file" >"$arch.txt")
done
cp ../LICENSE "$out/LICENSE"
cp ../NOTICE "$out/NOTICE"
cp "$(go env GOROOT)/LICENSE" "$out/GO-LICENSE"
(cd "$out"
 sha256sum obhod-router-check-* amd64.txt arm64.txt mipsle.txt GO-LICENSE LICENSE NOTICE >SHA256SUMS
 sha256sum -c SHA256SUMS)
