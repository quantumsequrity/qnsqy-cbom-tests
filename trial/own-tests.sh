# Runs the test classes that 22865 changes, and the other TLS classes of the same folders.
set -euo pipefail
java -version
git init -q kafka && cd kafka
git fetch -q --depth 1 https://github.com/apache/kafka.git "$BRANCH" && git checkout -q FETCH_HEAD
git log -1 --format='%H %cI %s'
code=0
./gradlew --no-daemon --console=plain --continue \
  clients:test --tests '*DefaultSslEngineFactoryTest' --tests '*SslFactoryTest' --tests '*SslTransportLayerTest' --tests '*SslTransportTls12Tls13Test' --tests '*SslVersionsTransportLayerTest' \
  core:test --tests 'kafka.server.KafkaConfigTest' \
  server:test --tests '*DynamicBrokerConfigTest' || code=$?
python3 -I ../trial/junit.py 8 .
exit $code
