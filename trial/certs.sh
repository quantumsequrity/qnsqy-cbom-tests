# certs.sh TLSDIR : curve and signature of each first certificate, and openssl verify against the CA file of its signer
cd $1; n=0; ok=0
v() { # file ca
  [ -f $1 ] || return; n=$((n+1)); r=$(openssl verify -CAfile $2 -untrusted $2 $1 2>&1 | tail -1); case "$r" in *": OK") ok=$((ok+1));; esac
  k=$(openssl x509 -in $1 -noout -text | awk '/NIST CURVE/{c=$3} /Public-Key:/{b=$0} /Signature Algorithm/{s=$3} END{gsub(/[^0-9]/,"",b); print (c?c:"RSA-" b), s}')
  printf '%-42s %-28s %s\n' "$1" "$k" "$r"; }
for t in client server request-header etcd/peer etcd/server; do [ -f $t-ca.crt ] && v $t-ca.crt $t-ca.crt; done
for f in client-*.crt; do case $f in client-ca*|client-auth-proxy.crt) ;; *) v $f client-ca.crt;; esac; done
v client-auth-proxy.crt request-header-ca.crt
for f in serving-*.crt; do v $f server-ca.crt; done
for f in etcd/client.crt etcd/server-client.crt; do v $f etcd/server-ca.crt; done; v etcd/peer-server-client.crt etcd/peer-ca.crt
for f in kube-*/*.crt; do [ -f "$f" ] && v $f server-ca.crt; done
echo "$ok of $n verified"
