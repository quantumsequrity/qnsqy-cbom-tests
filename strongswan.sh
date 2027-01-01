#!/bin/bash
# Runs inside debian:13 (OpenSSL 3.5). Does the IKEv2 proposal "default" of strongSwan's newest code offer ML-KEM when the plugins have it?
set -eu; export DEBIAN_FRONTEND=noninteractive; apt-get update -qq > /dev/null; apt-get install -qq -y git gcc make pkg-config automake autoconf libtool gettext gperf bison flex perl libgmp-dev libssl-dev openssl ca-certificates iproute2 > /dev/null 2>&1
cd "$(mktemp -d)"; git clone -q --depth 1 https://github.com/strongswan/strongswan src; cd src; echo "strongSwan $(git rev-parse HEAD) | $(git describe --tags --always 2> /dev/null) | $(openssl version)"
(./autogen.sh && ./configure --prefix=/usr --sysconfdir=/etc --enable-openssl --enable-ml --enable-swanctl --disable-stroke --disable-scripts && make -j4 && make install) > ../make.log 2>&1 || { tail -5 ../make.log; exit 1; }
cat > p.c <<'C'
#include <library.h>
#include <crypto/proposal/proposal.h>
int main(void){ library_init(NULL,"t"); lib->plugins->load(lib->plugins,"random nonce openssl ml hmac"); proposal_t *p; key_exchange_t *k;
 k=lib->crypto->create_ke(lib->crypto,ML_KEM_768); printf("the plugins offer ML_KEM_768: %s\n",k?"yes":"no");
 p=proposal_create_from_string(PROTO_IKE,"aes256gcm16-prfsha384-x25519-ke1_mlkem768"); if(p) printf("written out: %P\n",p);
 if((p=proposal_create_default_aead(PROTO_IKE))) printf("default, AEAD, IKE: %P\n",p); if((p=proposal_create_default(PROTO_IKE))) printf("default, IKE: %P\n",p);
 if((p=proposal_create_default(PROTO_ESP))) printf("default, ESP: %P\n",p); if((p=proposal_create_default(PROTO_AH))) printf("default, AH: %P\n",p);
 p=proposal_create_from_string(PROTO_ESP,"aes128-sha284"); printf("sha284 is %s\n",p?"accepted":"refused"); p=proposal_create_from_string(PROTO_ESP,"aes128-sha384"); printf("sha384 is %s\n",p?"accepted":"refused"); return 0; }
C
S=$PWD; gcc -include "$S/config.h" -I"$S/src/libstrongswan" p.c -o p -L/usr/lib/ipsec -lstrongswan -Wl,-rpath,/usr/lib/ipsec -w && ./p 2>/dev/null > out.txt; cut -c1-900 out.txt; echo "RESULT: ML-KEM in one of the four defaults: $(grep '^default' out.txt | grep -q ML_KEM && echo yes || echo no) ($(grep -c '^default' out.txt) lists read)"
