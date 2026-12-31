#!/bin/bash
# suite.sh FOLDER yes|no: the test suite that pull request 4930 brings, not changed, with the OpenSSL of this machine.
# Three of its 21 tests skip themselves when OpenSSL knows no hybrid groups: "yes" or "no" says what we expect of this machine.
# The same suite against main is the control: it has to find that main knows no hybrid group.
# FOLDER holds bin/zot-4930 and bin/zot-main, zot (the source at pull request 4930), go and bats.
set -u
folder=$1 hybrids=$2 PLANNED=42 n=0 good=0
export PATH="$folder/go/bin:$PATH" GOTOOLCHAIN=local
cd "$folder/zot" || exit 1
expected() { # SERVER NUMBER-OF-THE-TEST
  if [ "$2" -ge 19 ] && [ "$hybrids" = no ]; then echo "is skipped"; elif [ "$1" = main ] && [ "$2" -ge 16 ]; then echo fails; else echo passes; fi; }

echo "== versions"; openssl version; go version; "$folder/bats/bin/bats" --version; git log -1 --format='suite: %H'
for server in 4930 main; do
  echo; echo "== $([ $server = main ] && echo 'control, main' || echo "pull request $server")"
  mkdir -p bin; cp "$folder/bin/zot-$server" bin/zot-linux-amd64
  "$folder/bats/bin/bats" --formatter tap test/blackbox/fips140_tls.bats > "$folder/$server.tap" 2>&1
  while read -r result; do
    case $result in "not ok "*) got=fails rest=${result#not ok };; *"# skip"*) got="is skipped" rest=${result#ok }; rest=${rest%% \# skip*};; *) got=passes rest=${result#ok };; esac
    want=$(expected $server "${rest%% *}"); n=$((n+1))
    if [ "$want" = "$got" ]; then good=$((good+1)); echo "ok   $rest: $got"; else echo "BAD  $rest: expected '$want', got '$got'"; fi
  done < <(grep -E '^(ok|not ok) [0-9]+ ' "$folder/$server.tap")
  [ "$(grep -cE '^(ok|not ok) [0-9]+ ' "$folder/$server.tap")" = 21 ] || tail -30 "$folder/$server.tap"
  [ $server = main ] || grep -E '^# FAIL' "$folder/$server.tap"
done
echo; echo "planned $PLANNED, measured $n, as expected $good"
[ $n = $PLANNED ] && [ $good = $PLANNED ]
