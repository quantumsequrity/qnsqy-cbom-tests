#!/bin/bash
# h5bp/server-configs-nginx issue 375: does nginx still start with "/" between the groups, for each TLS library? And which group does a client get that sends only an X25519 key share?
set -u; J=$(nproc); P=$PWD/prefix; mkdir -p "$P"
sudo apt-get update -qq > /dev/null; sudo apt-get install -y -qq build-essential cmake ninja-build golang-go libpcre2-dev zlib1g-dev libssl-dev perl curl git > /dev/null 2>&1
NGX=$(git ls-remote --tags https://github.com/nginx/nginx 'refs/tags/release-*' | sed 's/.*release-//' | grep -v '\^' | sort -V | tail -1); H=$(git ls-remote https://github.com/h5bp/server-configs-nginx refs/heads/main | cut -f1)
OSSL=$(git ls-remote --tags https://github.com/openssl/openssl 'refs/tags/openssl-3.5.*' | sed 's/.*openssl-//' | grep -v '[\^-]' | sort -V | tail -1); LIBRE=$(curl -fsSL https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/ | grep -o 'libressl-[0-9.]*\.tar\.gz' | sort -Vu | tail -1)
AWS=$(git ls-remote --tags https://github.com/aws/aws-lc 'refs/tags/v[0-9]*' | sed 's/.*tags\///' | grep -v '[\^-]' | sort -V | tail -1); BORING=$(git ls-remote https://github.com/google/boringssl refs/heads/main | cut -f1)
echo "nginx $NGX | h5bp main $H | OpenSSL $OSSL | $LIBRE | AWS-LC $AWS | BoringSSL $BORING | $(openssl version)"
git clone -q --depth 1 -b "release-$NGX" https://github.com/nginx/nginx ngx
( git clone -q --depth 1 -b "openssl-$OSSL" https://github.com/openssl/openssl o && cd o && ./Configure no-shared no-tests no-docs --libdir=lib --prefix="$P/openssl35" && make -j"$J" && make install_sw ) > openssl35.log 2>&1 &
( curl -fsSL "https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/$LIBRE" | tar xz && cd "${LIBRE%.tar.gz}" && ./configure --disable-shared --disable-tests --prefix="$P/libressl" && make -j"$J" && make install ) > libressl.log 2>&1 &
( git clone -q --depth 1 -b "$AWS" https://github.com/aws/aws-lc a && cmake -GNinja -S a -B a/b -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$P/awslc" && ninja -C a/b install ) > awslc.log 2>&1 &
( git init -q g && cd g && git fetch -q --depth 1 https://github.com/google/boringssl "$BORING" && git checkout -q FETCH_HEAD && cmake -GNinja -B b -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$P/boringssl" && ninja -C b install ) > boringssl.log 2>&1 &
wait
ngx() { # NAME CC-OPT LD-OPT
  cp -r ngx "ngx-$1"; (cd "ngx-$1" && ./auto/configure --prefix="$(dirname "$PWD")/run-$1" --with-http_ssl_module --with-cc-opt="$2 -Wno-error" --with-ld-opt="$3" && make -j"$J" && make install) > "ngx-$1.log" 2>&1 && echo "built for $1: $("./run-$1/sbin/nginx" -V 2>&1 | grep -m1 'built with')" || { echo "BUILD FAILED $1"; tail -n 6 "$1.log"; tail -n 6 "ngx-$1.log"; grep -A12 -m1 "checking for OpenSSL library" "ngx-$1/objs/autoconf.err" | cut -c1-300; }; }
ngx openssl35 "-I$P/openssl35/include" "-L$P/openssl35/lib"; ngx libressl "-I$P/libressl/include" "-L$P/libressl/lib"; ngx awslc "-I$P/awslc/include" "-L$P/awslc/lib"; ngx boringssl "-I$P/boringssl/include" "-L$P/boringssl/lib -Wl,--no-as-needed -lstdc++"; ngx openssl30 "" ""
git init -q h && (cd h && git fetch -q --depth 1 https://github.com/h5bp/server-configs-nginx "$H" && git checkout -q FETCH_HEAD); openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost 2> /dev/null; [ -s c.pem ] && [ -s k.pem ] || { echo "NO CERTIFICATE"; exit 1; }
ask() { echo | timeout 10 "$P/openssl35/bin/openssl" s_client -connect 127.0.0.1:8443 -tls1_3 -groups "$1" 2>&1 | sed -n 's/^Negotiated TLS1.3 group: //p;s/^Peer Temp Key: //p;s/.*alert \(.*\)/alert \1/p' | head -1; }
for policy in balanced strict; do
  old=$(sed -n 's/^ *ssl_ecdh_curve *\(.*\);/\1/p' "h/h5bp/tls/policy_$policy.conf"); new=${old/X25519MLKEM768:/X25519MLKEM768\/}; echo; echo "=== $policy: today $old | agreed $new"
  for lib in openssl35 openssl30 awslc boringssl libressl; do for list in "$old" "$new"; do
    d=run-$lib; cp c.pem k.pem "$d/conf/"; sed "s|^\( *ssl_ecdh_curve\).*|\1 $list;|" "h/h5bp/tls/policy_$policy.conf" > "$d/conf/p.conf"
    printf 'events {}\nhttp { server { listen 127.0.0.1:8443 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; include p.conf; } }\n' > "$d/conf/nginx.conf"
    t=$("./$d/sbin/nginx" -t 2>&1); if echo "$t" | grep -q successful; then "./$d/sbin/nginx"; sleep .4
      echo "$lib | $list | starts | share X25519 only, hybrid offered: $(ask 'X25519MLKEM768:*X25519') | both shares: $(ask '*X25519MLKEM768:*X25519') | X25519 only: $(ask X25519)"; "./$d/sbin/nginx" -s stop; sleep .4
    else echo "$lib | $list | DOES NOT START: $(echo "$t" | grep -m1 emerg | sed 's/.*\[emerg\] //' | cut -c1-150)"; fi; done; done; done
