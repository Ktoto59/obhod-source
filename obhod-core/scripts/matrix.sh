#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run from any directory with Go 1.26.10 on PATH. No network deployment.
set -eu
cd "$(dirname "$0")/.."
out=${1:-../artifacts/native-core/matrix}
mkdir -p "$out"
out=$(cd "$out"; pwd)
case "$(go version)" in "go version go1.26.10 "*) ;; *) echo 'Use Go 1.26.10 for this experiment.' >&2;exit 1;; esac
go mod verify > "$out/verify.log"
: > "$out/manifest.txt"
for profile in ${PROFILES:-minimal standard router full}; do
 case "$profile" in
  minimal) tags="";;
  standard) tags=with_utls;;
  router) tags=with_utls,with_quic;;
  full) tags=with_utls,with_gvisor,with_quic,with_wireguard,with_awg;;
  *) echo "Unknown profile: $profile" >&2;exit 1;;
 esac
 TAGS="$tags" sh scripts/build.sh "$out/$profile" > "$out/$profile.log" 2>&1 || { tail -35 "$out/$profile.log";exit 1; }
 for target in ${TARGETS:-windows/amd64 linux/amd64 linux/arm64 linux/mipsle}; do
  sub="$profile/${target%/*}-${target#*/}"
  dir="$out/$sub"
  echo "$tags" > "$dir/tags.txt"
  (cd "$dir"; sha256sum -c SHA256SUMS >/dev/null)
  grep -q 'CGO_ENABLED=0' "$dir/version.txt"
  if [ "$target" = linux/mipsle ]; then grep -q 'GOMIPS=softfloat' "$dir/version.txt";fi
  forbidden='^github.com/sagernet/sing-box(/|$)|/cmd/sing-box$'
  case "$profile" in
   minimal|standard) forbidden="$forbidden|/(quic-go|sing-quic|wireguard-go|gvisor|amneziawg-go)(/|$)";;
   router) forbidden="$forbidden|/(wireguard-go|gvisor|amneziawg-go)(/|$)";;
  esac
  if [ "$profile" = minimal ];then forbidden="$forbidden|/utls(/|$)";fi
  if grep -E "$forbidden" "$dir/packages.txt" > "$dir/forbidden.txt"; then
    cat "$dir/forbidden.txt" >&2;exit 1
  fi
  printf '%s %s %s\n' "$sub" "$(cat "$dir/size.txt")" "$(cut -d' ' -f1 "$dir/SHA256SUMS")" | tee -a "$out/manifest.txt"
 done
done
