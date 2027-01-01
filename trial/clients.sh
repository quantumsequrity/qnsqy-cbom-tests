# Installs the released clients of each language into work/clients, from their official places: the newest of each on 1 January 2027,
# the last one without the hybrid, and the one after it.
set -euo pipefail
sudo apt-get -qq update && sudo apt-get -qq install -y protobuf-compiler >/dev/null # the Rust client needs it
src=$PWD/trial/clients; out=$PWD/work/clients; mkdir -p "$out"; cd "$out"
java_() { # version
  mkdir -p "java-$1" && printf '<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId><artifactId>t</artifactId><version>1</version><dependencies><dependency><groupId>org.apache.pulsar</groupId><artifactId>pulsar-client</artifactId><version>%s</version></dependency></dependencies></project>' "$1" > "java-$1/pom.xml"
  mvn -q -B -f "java-$1/pom.xml" dependency:copy-dependencies -DoutputDirectory=lib
  "$JAVA_HOME_21_X64/bin/javac" -cp "java-$1/lib/*" -d "java-$1" "$src/Released.java"; }
cpp() {
  mkdir -p "cpp-$1" && for d in apache-pulsar-client apache-pulsar-client-dev; do curl -sSf -o d.deb "https://archive.apache.org/dist/pulsar/pulsar-client-cpp-$1/deb-x86_64/$d.deb"; dpkg-deb -x d.deb "cpp-$1"; done; rm d.deb
  lib=$(dirname "$(find "$PWD/cpp-$1" -name 'libpulsar.so*' | head -n 1)")
  g++ -std=c++17 "$src/client.cc" -I"cpp-$1/usr/include" -L"$lib" -Wl,-rpath,"$lib" -lpulsar -o "cpp-$1/client"; }
python_() { python3 -m venv "python-$1" && "python-$1/bin/pip" -q install "pulsar-client==$1"; }
node_() { mkdir -p "node-$1" && cp "$src/client.js" "node-$1/" && npm --prefix "node-$1" install --silent --no-fund --no-audit "pulsar-client@$1"; }
go_() { mkdir -p go && cp "$src/main.go" go/ && ( cd go && go mod init client && go get "github.com/apache/pulsar-client-go@v$1" && go mod tidy && go build -o client . ) 2>&1 | tail -n 3; }
rust() { cp -r "$src" "rust-$1" && ( cd "rust-$1" && cargo build -q --release --no-default-features --features "$1" ); }
dotnet_() { mkdir -p dotnet && cp "$src/client.csproj" "$src/Program.cs" dotnet/ && dotnet publish -v q --nologo -c Release -o dotnet/out dotnet/client.csproj; }
for v in 5.0.2 4.2.6 4.2.5 4.1.3 4.0.15; do java_ "$v"; done
for v in 4.2.0 4.0.1 4.0.0; do cpp "$v"; done
for v in 3.13.0 3.10.0 3.9.0; do python_ "$v"; done
for v in 1.18.0 1.17.0 1.16.0; do node_ "$v"; done
go_ 0.21.0; dotnet_
for f in native aws-lc-rs ring; do rust "$f"; done
# Programs that take the OpenSSL of the system: the runner has 3.0, this image has 3.5.
printf 'FROM %s\nRUN apt-get -qq update && apt-get -qq install -y --no-install-recommends openssl libssl3t64 >/dev/null\n' "$DEBIAN_IMAGE" | docker build -q -t debian13 -
openssl version; docker run --rm debian13 openssl version; go version; rustc --version; node --version; python3 --version; dotnet --version; "$JAVA_HOME_21_X64/bin/java" -version 2>&1 | sed -n 2p
grep -h "pulsar-client-go \|^go " go/go.mod; grep -A1 'name = "rustls"' rust-aws-lc-rs/Cargo.lock | tail -n 1; ls
