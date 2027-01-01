#!/bin/bash
# Runs as root inside debian:13 (OpenSSL 3.5) and debian:12 (OpenSSL 3.0). A change for coturn (coturn.patch: --ec-curve-name takes every group that OpenSSL knows), put on today's main:
# which key exchange clients get without and with it, both ways to build, the unit tests, and every test script that coturn's own workflow for Linux runs.
set -u; export DEBIAN_FRONTEND=noninteractive; apt-get update -qq > /dev/null
apt-get install -qq -y build-essential clang cmake ninja-build git pkgconf python3 wget curl libevent-dev libssl-dev libpq-dev libsqlite3-dev libhiredis-dev libmongoc-dev libmicrohttpd-dev sqlite3 openssl iproute2 procps ca-certificates > /tmp/apt.log 2>&1 || { tail -n 5 /tmp/apt.log; exit 1; }
ip link add dummy0 type dummy; ip addr add 10.9.9.1/24 dev dummy0; ip link set dummy0 up
cd /tmp; git clone -q --depth 1 https://github.com/coturn/coturn before; echo "coturn main $(git -C before rev-parse HEAD) | $(openssl version) | $(. /etc/os-release; echo "$PRETTY_NAME")"
cp -a before after; git -C after apply --whitespace=error-all /s/coturn.patch && echo "the change fits" || { echo "THE CHANGE DOES NOT FIT"; exit 1; }
for w in before after; do (cd $w && ./configure > c.log 2>&1 && make -j2 > m.log 2>&1 && make install "prefix=$PWD" > i.log 2>&1 && echo "$w: configure and make: built, warnings: $(grep -c 'warning:' m.log)" || { echo "$w: BUILD FAILED"; tail -n 5 $w/m.log; }) & done
(cp -a after cm; cmake -G Ninja -S cm -B cm/b -DBUILD_TESTING=ON > cm.log 2>&1 && cmake --build cm/b > cb.log 2>&1 && echo "after: cmake: built, warnings: $(grep -c 'warning:' cb.log); $(ctest --test-dir cm/b 2>&1 | grep 'tests passed')" || { echo "after: CMAKE BUILD FAILED"; tail -n 5 cm.log cb.log; }) & wait
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost 2> /dev/null
ask() { openssl s_client -connect 127.0.0.1:5349 "$@" < /dev/null 2> /dev/null | sed -n 's/^Negotiated TLS1.3 group: *//p;s/^\(Server\|Peer\) Temp Key: *//p' | head -n 1; }
echo; echo "--ec-curve-name | before: TLS 1.3, TLS 1.2 | after: TLS 1.3, TLS 1.2 | the log after"
for g in "" X25519MLKEM768 X25519MLKEM768:X25519:P-256 X25519:P-256 P-384 secp384r1 nonsense; do line="${g:-(not set)}"
  for w in before after; do /tmp/$w/bin/turnserver -n -L 127.0.0.1 --listening-port 3478 --tls-listening-port 5349 --cert /tmp/c.pem --pkey /tmp/k.pem --no-auth --log-file stdout ${g:+--ec-curve-name "$g"} > $w.srv 2>&1 & s=$!
    for i in $(seq 40); do (echo > /dev/tcp/127.0.0.1/5349) 2> /dev/null && break; sleep .2; done; a=$(ask -tls1_3); b=$(ask -tls1_2); line="$line | ${a:-no connection}, ${b:-no connection}"; kill $s; wait $s 2> /dev/null; done
  echo "$line | $(grep -iE 'curve|group' after.srv | sed 's/^[0-9: ]*//' | sort -u | head -n 2 | cut -c1-120 | paste -sd/)"; done
echo; (cd after && make check > check.log 2>&1; echo "make check: exit $?; $(grep -hE '[0-9]+ Tests [0-9]+ Failures' check.log | awk '{t+=$1;f+=$3} END {print t" tests, "f" failures"}')")
echo "the new test on the server without the change: $(cp -a before old; cp after/examples/run_tests_tls_versions.sh old/examples/; cd old/examples; bash ./run_tests_tls_versions.sh > /tmp/old.log 2>&1 && echo 'passes (WRONG)' || echo "fails: $(grep -v INFO /tmp/old.log | grep -i fail | head -n 1 | cut -c1-120)")"
planned=0; good=0; cd after/examples; while read -r line; do planned=$((planned + 1)); t=$(date +%s); [[ $line == *.py || $line == *bash* || $line == *=* ]] && c=$line || c="bash $line"; timeout 400 bash -c "$c" > "/tmp/t$planned.log" 2>&1; r=$?; f=$(grep -c FAIL "/tmp/t$planned.log"); k=$(grep -c SKIP "/tmp/t$planned.log"); [ $r = 0 ] && [ "$f" = 0 ] && good=$((good + 1)); echo "  $line: exit $r, FAIL $f, SKIP $k, $(($(date +%s) - t)) s"; [ $r = 0 ] && [ "$f" = 0 ] || grep -v INFO "/tmp/t$planned.log" | tail -n 4 | cut -c1-200; done < <(sed -n 's/^ *- run: *\(.*run_tests.*\)/\1/p' /tmp/after/.github/workflows/linux.yml)
echo "RESULT: coturn's own scripts with the change: $good of $planned good"; [ "$good" = "$planned" ] && [ "$planned" -gt 20 ]
