#!/usr/bin/env bash
# One part of the measurement: every twentieth image of images.tsv. For each one
# its digest, its day, its base system, the programs that hold a TLS library, and
# with handshake.sh the key exchange that its OpenSSL library uses by default.
set -uo pipefail
part=$1; mkdir -p out/data; i=-1; bad=0; refs=()
while IFS=$'\t' read -r name tag _; do
  i=$((i+1)); [ $((i % 20)) -eq "$part" ] || continue
  s=$(date +%s); d=out/data/$name; mkdir -p "$d"; ref=""
  for try in "docker.io/library/$name:$tag" "public.ecr.aws/docker/library/$name:$tag" "mirror.gcr.io/library/$name:$tag"; do
    for _ in 1 2; do timeout 600 docker pull -q --platform linux/amd64 "$try" > /dev/null 2> "$d/pull.err" && { ref=$try; break 2; }; sleep 5; done
  done
  if [ -z "$ref" ]; then echo "$name: not pulled"; bad=1; continue; fi
  docker image inspect "$ref" --format '{{json .}}' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({k:d.get(k) for k in ("RepoDigests","Created","Size","Architecture","Os")}))' > "$d/image.json"
  c=$(docker create --platform linux/amd64 "$ref" /x) && docker export "$c" -o fs.tar && docker rm "$c" > /dev/null
  timeout 900 python3 look.py fs.tar "$d/look.json" 2> "$d/look.err"; rl=$?; rm -f fs.tar
  python3 -c 'import json,sys; print(json.dumps(dict(name=sys.argv[1],tag=sys.argv[2],source=sys.argv[3],look=int(sys.argv[4]))))' "$name" "$tag" "$ref" "$rl" > "$d/run.json"
  [ "$rl" -eq 0 ] || bad=1
  echo "$name:$tag look $rl, $(( $(date +%s) - s )) s"
  refs+=("$ref")
done < images.tsv
# The images stay until here: handshake.sh takes the copies that are pulled.
bash handshake.sh "${refs[@]}" > out/data/handshake.tsv 2> out/data/handshake.err || bad=1
wc -l < out/data/handshake.tsv
# Where the library can do the hybrid and the settings of the system leave it
# out: the line that the article gives, and then the same test again.
while IFS=$'\t' read -r ref version _ group; do
  [[ "$version" =~ ^OpenSSL\ (3\.[5-9]|3\.[1-9][0-9]|[4-9])\. ]] && [[ "$group" = x25519 ]] || continue
  name=${ref##*/}; name=${name%%:*}; mkdir -p "one/$name" out/data/switch
  printf 'FROM %s\nUSER 0\nRUN if command -v dnf; then dnf -y install crypto-policies-scripts; else microdnf -y install crypto-policies-scripts; fi && update-crypto-policies --set DEFAULT:PQ\n' "$ref" > "one/$name/Dockerfile"
  { timeout 900 docker build --progress=plain -t "try-$name" "one/$name" > "out/data/switch/$name.log" 2>&1; echo "build $?"; bash handshake.sh "try-$name"; } > "out/data/switch/$name.txt" 2>&1 < /dev/null
  echo "$name: one line more"
done < <(sort -u out/data/handshake.tsv)
tar -C out -czf out/part.tar.gz data
openssl enc -aes-256-ctr -pbkdf2 -iter 200000 -salt -pass env:STUDY_KEY -in out/part.tar.gz -out out/part.enc && rm -rf out/part.tar.gz out/data
exit $bad
