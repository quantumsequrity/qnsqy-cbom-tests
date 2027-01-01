# Builds the server distribution of Apache Pulsar from one commit. usage: build.sh COMMIT FOLDER
set -euo pipefail
out=$(realpath -m "$2"); mkdir -p "$out"
git init -q pulsar && cd pulsar
git fetch -q --depth 1 https://github.com/apache/pulsar.git "$1" && git checkout -q FETCH_HEAD
./gradlew --no-daemon --console=plain serverDistTar
cp distribution/server/build/distributions/apache-pulsar-*-bin.tar.gz "$out/server.tar.gz"
{ echo "commit  $(git rev-parse HEAD)  $(git log -1 --format=%cI)"
  echo "version $(grep ^version= gradle.properties)"
  echo "built   $(date -u +%FT%TZ) with $(java -version 2>&1 | sed -n 2p)"
  sha256sum "$out/server.tar.gz" | cut -d' ' -f1 | sed 's/^/sha256  /'; } > "$out/BUILD.txt"
