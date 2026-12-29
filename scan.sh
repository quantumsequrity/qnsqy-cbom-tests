#!/usr/bin/env bash
# One part of the study: every twentieth image of images.tsv.
set -uo pipefail
part=$1; mkdir -p out/data
A=qnsqy-cbom-1.0.0-linux-x86_64
curl -fsSL -o t.tgz "https://github.com/quantumsequrity/qnsqy-cbom/releases/download/v1.0.0/$A.tar.gz"
echo "9ef9a06ac8174795a8bfaea3457b003979c8e4ad8d5cd0ef0e019124f9df9c77  t.tgz" | sha256sum -c || exit 1
tar -xzf t.tgz; tool=$PWD/$A/qnsqy-cbom
i=-1; bad=0
while IFS=$'\t' read -r name tag pulls; do
  i=$((i+1)); [ $((i % 20)) -eq "$part" ] || continue
  s=$(date +%s); d=out/data/$name; mkdir -p "$d"; ref=""
  for try in "docker.io/library/$name:$tag" "public.ecr.aws/docker/library/$name:$tag" "mirror.gcr.io/library/$name:$tag"; do
    for n in 1 2; do timeout 600 docker pull -q --platform linux/amd64 "$try" >/dev/null 2>"$d/pull.err" && { ref=$try; break 2; }; sleep 5; done
  done
  if [ -z "$ref" ]; then echo "$name: not pulled"; bad=1; continue; fi
  docker image inspect "$ref" --format '{{json .}}' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({k:d.get(k) for k in ("RepoDigests","Created","Size","Architecture","Os")}))' > "$d/image.json"
  c=$(docker create --platform linux/amd64 "$ref" /x) && docker export "$c" -o fs.tar && docker rm "$c" >/dev/null
  timeout 900 "$tool" scan fs.tar --output "$d/cbom.json" --write "text=$d/report.txt" -q 2>"$d/scan.err"; rc=$?
  timeout 900 python3 look.py fs.tar "$d/look.json" 2>"$d/look.err"; rl=$?
  printf '{"name":"%s","tag":"%s","pulls":%s,"from":"%s","scan":%s,"look":%s,"fs":%s,"seconds":%s}\n' "$name" "$tag" "$pulls" "$ref" "$rc" "$rl" "$(stat -c %s fs.tar)" "$(( $(date +%s) - s ))" > "$d/run.json"
  echo "$name:$tag scan $rc look $rl, $(( $(date +%s) - s )) s"
  [ "$rc" -eq 0 ] && [ "$rl" -eq 0 ] || bad=1
  rm -f fs.tar; docker image rm -f "$ref" >/dev/null 2>&1; docker system prune -af >/dev/null 2>&1
done < images.tsv
tar -C out -czf out/part.tar.gz data
openssl enc -aes-256-ctr -pbkdf2 -iter 200000 -salt -pass env:STUDY_KEY -in out/part.tar.gz -out out/part.enc && rm -rf out/part.tar.gz out/data
exit $bad
