#!/bin/bash
# Runs inside debian:13 (OpenSSL 3.5). Does the IKEv2 proposal "default" of strongSwan's newest code offer ML-KEM when the plugins have it?
set -eu; export DEBIAN_FRONTEND=noninteractive; apt-get update -qq > /dev/null; apt-get install -qq -y git gcc make pkg-config automake autoconf libtool gettext gperf bison flex perl libgmp-dev libssl-dev openssl ca-certificates iproute2 > /dev/null 2>&1
cd "$(mktemp -d)"; git clone -q --depth 1 https://github.com/strongswan/strongswan src; cd src; echo "strongSwan $(git rev-parse HEAD) | $(git describe --tags --always 2> /dev/null) | $(openssl version)"
(./autogen.sh && ./configure --prefix=/usr --sysconfdir=/etc --enable-openssl --enable-ml --enable-swanctl --disable-stroke --disable-scripts && make -j4 && make install) > ../make.log 2>&1 || { tail -5 ../make.log; exit 1; }
cat > /etc/swanctl/conf.d/t.conf <<'C'
connections {
  one { version = 2
    remote_addrs = 192.0.2.9
    proposals = default
    local { auth = psk
      id = a }
    remote { auth = psk
      id = b }
    children { c { esp_proposals = default } } }
  two { version = 2
    remote_addrs = 192.0.2.10
    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768, default
    local { auth = psk
      id = a }
    remote { auth = psk
      id = b }
    children { d { esp_proposals = default } } }
}
secrets { ike-1 { secret = test } }
C
cat > /etc/strongswan.d/log.conf <<'C'
charon { filelog { l { path = /tmp/charon.log
  default = 1
  cfg = 2
  ike = 2
  flush_line = yes } } }
C
C=$(find /usr/libexec /usr/lib -name charon -type f | head -1); echo "charon: $C"; mkdir -p /var/run; "$C" > /tmp/out.log 2>&1 &
for i in $(seq 1 20); do [ -S /var/run/charon.vici ] && break; sleep 1; done; [ -S /var/run/charon.vici ] || { echo "charon did not start"; tail -25 /tmp/out.log; tail -25 /tmp/charon.log || true; }
swanctl --load-all > /tmp/load.log 2>&1 || tail -5 /tmp/load.log
echo "--- the plugins offer:"; swanctl --list-algs | grep -i ML_KEM || echo "no ML-KEM at all"
(timeout 4 swanctl --initiate --child c || true) > /dev/null 2>&1; (timeout 4 swanctl --initiate --child d || true) > /dev/null 2>&1
echo "--- proposals in the log:"; grep -E 'configured proposals|proposals: ' /tmp/charon.log | cut -c1-900 | sort -u | head
swanctl --list-conns --raw 2> /dev/null | head -c 300; echo
echo "RESULT: default offers ML-KEM: $(grep -E 'configured proposals' /tmp/charon.log | head -1 | grep -q 'ML_KEM' && echo yes || echo no)"
cat > p.c <<'C'
#include <library.h>
#include <crypto/proposal/proposal.h>
int main(void){ library_init(NULL,"t"); lib->plugins->load(lib->plugins,"random nonce openssl ml hmac"); proposal_t *p;
 if((p=proposal_create_default_aead(PROTO_IKE))) printf("default, AEAD, IKE: %P\n",p); if((p=proposal_create_default(PROTO_IKE))) printf("default, IKE: %P\n",p);
 if((p=proposal_create_default(PROTO_ESP))) printf("default, ESP: %P\n",p); if((p=proposal_create_default(PROTO_AH))) printf("default, AH: %P\n",p);
 p=proposal_create_from_string(PROTO_ESP,"aes128-sha284"); printf("sha284 is %s\n",p?"accepted":"refused"); p=proposal_create_from_string(PROTO_ESP,"aes128-sha384"); printf("sha384 is %s\n",p?"accepted":"refused"); return 0; }
C
S=$PWD; gcc -include "$S/config.h" -I"$S/src/libstrongswan" p.c -o p -L/usr/lib/ipsec -lstrongswan -Wl,-rpath,/usr/lib/ipsec -w && ./p 2>/dev/null | cut -c1-900
