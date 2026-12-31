#!/bin/bash
# build.sh FOLDER NAME:COMMIT ...: FOLDER/bin/zot-NAME for each commit of project-zot/zot, built as "make binary-minimal" does it, with the Go of $GO
set -eu
folder=$1; shift
mkdir -p "$folder/bin"; git init -q "$folder/zot"; cd "$folder/zot"
for one in "$@"; do
  name=${one%%:*} commit=${one#*:}
  git fetch -q --depth 1 https://github.com/project-zot/zot "$commit"; git checkout -q "$commit"
  docker run --rm -v "$PWD:/src:ro" -v "$folder/bin:/out" -v go-build:/root/.cache/go-build -v go-mod:/go/pkg/mod -w /src \
    -e CGO_ENABLED=0 -e GOEXPERIMENT=jsonv2 "$GO" go build -buildvcs=false -trimpath -ldflags "-s -w" -o "/out/zot-$name" ./cmd/zot 2>&1 | { grep -v "^go: downloading" || true; }
  test -x "$folder/bin/zot-$name"; echo "zot-$name: built from $(git log -1 --format='%H, %s')"
done
