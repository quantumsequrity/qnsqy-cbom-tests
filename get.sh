#!/bin/bash
# Fetches the released programs, checks them, and builds the same etcd tags once
# more with the Go that is in the PATH.
# get.sh BIN etcd-3.7.5 etcd-3.6.18 kube-apiserver-1.38.0 ...
set -euo pipefail
bin=$(realpath -m "$1"); shift
mkdir -p "$bin"
declare -A commit=(
  [3.5.37]=2f2d50fba667842387f67a5dfcbbeb497768a5a2
  [3.6.18]=b75920eaf0766ba8c1cb373a6b426a1004986002
  [3.7.5]=fa584c3d18508839a18415675572391aeacd0646
)
get() { curl -fsSL --retry 3 -o "$2" "$1"; }
for x in "$@"; do
  v=${x##*-}
  case $x in
    etcd-*)
      mkdir -p "$bin/etcd-$v"
      f=etcd-v$v-linux-amd64
      get "https://github.com/etcd-io/etcd/releases/download/v$v/$f.tar.gz" "$bin/$f.tar.gz"
      get "https://github.com/etcd-io/etcd/releases/download/v$v/SHA256SUMS" "$bin/sums"
      (cd "$bin" && grep " $f.tar.gz\$" sums | sha256sum -c -)
      tar -xzf "$bin/$f.tar.gz" -C "$bin/etcd-$v" --strip-components 1 "$f/etcd" "$f/etcdctl"
      rm "$bin/$f.tar.gz" "$bin/sums"
      git clone -q --depth 1 --branch "v$v" https://github.com/etcd-io/etcd "$bin/src-$v" 2>/dev/null
      [ "$(git -C "$bin/src-$v" rev-parse HEAD)" = "${commit[$v]}" ]
      go=$(go env GOVERSION)
      for part in server:etcd etcdctl:etcdctl; do
        (cd "$bin/src-$v/${part%:*}" && CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -ldflags=-s -o "$bin/etcd-$v-$go/${part#*:}" .)
      done
      ;;
    kube-apiserver-*)
      get "https://dl.k8s.io/release/v$v/bin/linux/amd64/kube-apiserver" "$bin/$x"
      get "https://dl.k8s.io/release/v$v/bin/linux/amd64/kube-apiserver.sha256" "$bin/sum"
      echo "$(cat "$bin/sum")  $bin/$x" | sha256sum -c -
      rm "$bin/sum"
      chmod 755 "$bin/$x"
      ;;
  esac
done
