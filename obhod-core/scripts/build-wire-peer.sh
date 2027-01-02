#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Build a separate, test-only Linux server from the existing client archive.
set -eu
test "$#" = 2 || { echo 'usage: build-wire-peer.sh source.zip output' >&2; exit 2; }
src=$(realpath "$1")
out=$(realpath -m "$2")
hash=3b38ce0abc2308cc0f1b489f452dab3956f9381aaabc351b8c3b89293fca6375
test "$(sha256sum "$src" | cut -d' ' -f1)" = "$hash" || { echo 'unexpected source' >&2; exit 1; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python3 -m zipfile -e "$src" "$work"
cd "$work/amnezia-box-57276220a20679cad762c9644f6abdaf39ab7688"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
case "$(go version)" in "go version go1.26.10 "*) ;; *) echo 'Go 1.26.10 required' >&2;exit 1;; esac
tags=with_gvisor,with_wireguard,with_awg
go build -mod=readonly -tags "$tags" -trimpath -buildvcs=false -ldflags="-s -w" -o "$out" ./cmd/sing-box
go version -m "$out"
sha256sum "$out"
