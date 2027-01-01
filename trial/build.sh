# Builds the distribution of Apache Kafka from one commit. usage: build.sh COMMIT FOLDER
set -euo pipefail
out=$(realpath -m "$2"); mkdir -p "$out"
git init -q kafka && cd kafka
git fetch -q --depth 1 https://github.com/apache/kafka.git "$1" && git checkout -q FETCH_HEAD
./gradlew --no-daemon --console=plain releaseTarGz -x test
cp core/build/distributions/kafka_2.13-*-SNAPSHOT.tgz "$out/server.tar.gz"
{ echo "commit  $(git rev-parse HEAD)  $(git log -1 --format=%cI)"
  echo "version $(grep ^version= gradle.properties)"
  echo "built   $(date -u +%FT%TZ) with $(java -version 2>&1 | sed -n 2p)"
  sha256sum "$out/server.tar.gz" | cut -d' ' -f1 | sed 's/^/sha256  /'; } > "$out/BUILD.txt"
