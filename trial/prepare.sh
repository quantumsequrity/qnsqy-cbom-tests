# Test certificates for this run only, the server, and a container with OpenSSL 3.5. usage: prepare.sh FOLDER-WITH-SERVER
set -euo pipefail
mkdir -p work/pki work/server
( cd work/pki
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=test ca" -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout srv.key -out srv.csr 2>/dev/null
  openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile <(echo "subjectAltName=DNS:localhost,IP:127.0.0.1") -out srv.crt 2>/dev/null
  chmod 644 *.key )
tar xzf "$1/server.tar.gz" -C work/server --strip-components=1
cat "$1/BUILD.txt"; java -version 2>&1
ls work/server/lib | grep -E 'netty-handler-4|netty-tcnative|conscrypt' | sort
docker run -d --name openssl --network host -v "$PWD/work/pki:/pki:ro" --entrypoint sleep "$OPENSSL_IMAGE" 100000 >/dev/null
docker exec openssl openssl version
