#!/bin/sh
# The clients that no container of cases.py has, into FOLDER: tools.sh openssl-VERSION|libraries|browsers FOLDER
set -eu
what=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
cores=$(getconf _NPROCESSORS_ONLN)
work=$(mktemp -d)
cd "$work"

get() { # address, SHA-256
    curl -fsSL --retry 5 --retry-all-errors -o archive.tar.gz "$1"
    echo "$2  archive.tar.gz" | sha256sum -c -
    tar xf archive.tar.gz
}
checkout() { # repository, commit, folder
    git init -q "$3"
    git -C "$3" fetch -q --depth 1 "$1" "$2"
    git -C "$3" checkout -q FETCH_HEAD
}

case $what in
openssl-*)
    case $what in
    openssl-3.4.8) sum=9de9ce2f29e584044ae07ab93fc601637be01fdc91d109c5a655ec7419e6022b ;;
    openssl-3.6.5) sum=a2157c2830efdec3788939b00c9b0638306d3f0bbb76dc4832ee503bb397df98 ;;
    openssl-4.0.4) sum=88224ea8adb1e1802465e2c9095decc7ab8b44b55b9bcf734745bfc2acfa4cd2 ;;
    openssl-4.1.1) sum=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 ;;
    esac
    get "https://github.com/openssl/openssl/releases/download/$what/$what.tar.gz" "$sum"
    cd "$what"
    ./Configure linux-x86_64 no-shared no-tests >configure.log
    make -j"$cores" build_programs >make.log 2>&1 || { tail -50 make.log; exit 1; }
    cp apps/openssl "$out/openssl"
    ;;
libraries)
    get https://github.com/ducaale/xh/releases/download/v0.26.3/xh-v0.26.3-x86_64-unknown-linux-musl.tar.gz \
        cbbf53bd76007d57d95e4bed8ba7fb3b7fcec22af4bdfc1ff119cd5de351e74f
    cp xh-*/xh "$out/xh"
    checkout https://github.com/google/boringssl c7106ddc0d6b65b3bfbc82513f521ab7f53dbe94 boringssl
    cmake -GNinja -S boringssl -B boringssl/build -DCMAKE_BUILD_TYPE=Release >cmake.log
    ninja -C boringssl/build bssl >ninja.log 2>&1 || { tail -50 ninja.log; exit 1; }
    cp boringssl/build/bssl "$out/bssl"
    echo "BoringSSL 0.20261208.0" >"$out/bssl.version"
    checkout https://github.com/rustls/rustls b2228364e2f5165f81be82d9d1e8f871a22cf190 rustls
    (cd rustls && cargo build -q --release --locked -p rustls-examples --bin tlsclient-mio)
    cp rustls/target/release/tlsclient-mio "$out/tlsclient-mio"
    echo "rustls 0.23.49" >"$out/tlsclient-mio.version"
    ;;
browsers) # the nightly build of 31 December 2026
    get https://archive.mozilla.org/pub/firefox/nightly/2026/12/2026-12-31-09-44-19-mozilla-central/firefox-164.0a1.en-US.linux-x86_64.tar.xz \
        66afd247d04d3bcef8f7c381a0277435f8700e6f81e0677c7548ab5584370934
    mv firefox "$out/firefox-164"
    ;;
esac
cd "$out"
rm -rf "$work"
ls -l
