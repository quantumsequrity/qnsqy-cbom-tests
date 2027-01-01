# Runs the tests that 28190 adds or changes for the named groups, and the two test classes of 28116 on top of them.
set -euo pipefail
java -version
git init -q pulsar && cd pulsar
git fetch -q --depth 1 https://github.com/apache/pulsar.git "$BRANCH" && git checkout -q FETCH_HEAD
git fetch -q --depth 1 https://github.com/apache/pulsar.git "$TESTS"
git checkout FETCH_HEAD -- pulsar-broker/src/test/java/org/apache/pulsar/client/api/PostQuantumTlsTest.java \
  pulsar-common/src/test/java/org/apache/pulsar/common/tls/impl/PostQuantumKeyExchangeTest.java
git log -1 --format='%H %cI %s'; git status --short
code=0
./gradlew --no-daemon --console=plain --continue -PtestRetryCount=0 \
  :pulsar-common:test --tests '*TlsNamedGroupsTest' --tests '*TlsNamedGroupsHandshakeTest' --tests '*SslParametersSynthesisTest' --tests '*PostQuantumKeyExchangeTest' \
  :pulsar-broker-common:test --tests '*JettyTlsFactoryTest' --tests '*DefaultBrokerTlsPolicyTest' \
  :pulsar-client-original:test --tests '*ClientBuilderImplTest' --tests '*ConfigurationDataUtilsTest' \
  :pulsar-client-admin-original:test --tests '*PulsarAdminBuilderImplTest' \
  :pulsar-client-tools:test --tests '*PulsarClientToolTest' \
  :pulsar-proxy:test --tests '*ProxyTlsFactoriesTest' --tests '*ProxyPostQuantumTlsTest' --tests '*SslContextFallbackSynthesisTest' \
  :pulsar-broker:test --tests '*TlsNamedGroupsLogTest' --tests '*PostQuantumTlsTest' || code=$?
python3 -I ../trial/junit.py 15 .
exit $code
