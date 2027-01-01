# Builds the test image of Apache Pulsar from the branch and runs the container test of 28190: a cluster whose broker and proxy accept only the hybrid.
set -euo pipefail
java -version
git init -q pulsar && cd pulsar
git fetch -q --depth 1 https://github.com/apache/pulsar.git "$BRANCH" && git checkout -q FETCH_HEAD
git log -1 --format='%H %cI %s'
./gradlew --no-daemon --console=plain :tests:java-test-image:dockerBuild -PdockerJavaVersion=25
docker run --rm apachepulsar/java-test-image:latest java -version
export PULSAR_TEST_IMAGE_NAME=apachepulsar/java-test-image:latest
code=0
./gradlew --no-daemon --console=plain --no-configuration-cache :tests:integration:integrationTest -Pinttest.skipDockerBuild -PtestRetryCount=0 \
  --tests 'org.apache.pulsar.tests.integration.tls.PostQuantumTlsTest' || code=$?
python3 -I ../trial/junit.py 1 .
exit $code
