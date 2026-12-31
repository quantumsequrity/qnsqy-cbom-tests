#!/usr/bin/env bash
# Which key exchange does TLS use in a container image, when a program there
# takes the defaults of the image's own OpenSSL library?
#
#   ./handshake.sh IMAGE...              for example: ./handshake.sh nginx ubuntu:24.04
#   ./handshake.sh --csv FILE            the images of a table, by their digests
#
# Needs Docker (or Podman: DOCKER=podman) on a 64-bit Intel or AMD device. In
# each image it starts probe.c, without a network and without rights: a client
# and a server in one process, which make one TLS connection with each other.
# One line for each library: image, version of OpenSSL, protocol, key exchange.
set -euo pipefail
docker="${DOCKER:-docker}"
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
platform=linux/amd64

images=()
if [ "${1:-}" = --csv ]; then
  while IFS=, read -r rank image tag digest _; do
    [ "$rank" = rank ] || images+=("$image@$digest")
  done < "${2:?the name of the table}"
else
  images=("$@")
fi
[ ${#images[@]} -gt 0 ] || { sed -n '2,13s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; exit 2; }

# The probe, once for systems with glibc and once for Alpine Linux and others
# with musl. Both are built on old systems, so that they start on new ones too.
"$docker" run --rm --platform "$platform" -v "$here/probe.c:/probe.c:ro" debian:12 sh -c \
  '(apt-get -qq update && apt-get -qq install -y gcc libc6-dev) >/dev/null && gcc -O1 -o /tmp/p /probe.c -ldl && cat /tmp/p' 2> /dev/null > "$work/glibc" < /dev/null
"$docker" run --rm --platform "$platform" -v "$here/probe.c:/probe.c:ro" alpine:3.18 sh -c \
  'apk add -q gcc musl-dev >/dev/null && gcc -O1 -o /tmp/p /probe.c && cat /tmp/p' 2> /dev/null > "$work/musl" < /dev/null
for kind in glibc musl; do
  [ "$(head -c 4 "$work/$kind" | tail -c 3)" = ELF ] || { echo "the probe for $kind could not be built" >&2; exit 1; }
done
chmod 755 "$work" "$work/glibc" "$work/musl"

for image in "${images[@]}"; do
  # An image that is only on this device is taken as it is.
  "$docker" pull -q --platform "$platform" "$image" > /dev/null 2>&1 < /dev/null || "$docker" image inspect "$image" > /dev/null 2>&1 ||
    { printf '%s\tcannot be pulled\n' "$image"; continue; }
  # Where the image keeps the library: from its list of files, so that it works
  # for images without a shell too.
  box="$("$docker" create --platform "$platform" "$image" none 2> /dev/null < /dev/null)"
  "$docker" export "$box" | tar -t 2> /dev/null | grep -E '(^|/)libcrypto(-[0-9a-f]+)?\.so[.0-9]*$' > "$work/list" || true
  "$docker" rm "$box" > /dev/null
  found=0
  while IFS= read -r crypto; do
    ssl="${crypto/libcrypto/libssl}"
    for kind in glibc musl; do
      line="$("$docker" run --rm --platform "$platform" --network none --read-only --cap-drop ALL --user 0 \
        -v "$work/$kind:/probe:ro" -e LD_LIBRARY_PATH="/$(dirname "$crypto")" --entrypoint /probe "$image" "/$crypto" "/$ssl" 2> /dev/null < /dev/null)" || true
      [ -z "$line" ] || break
    done
    [ -n "$line" ] || continue
    printf '%s\t%s\n' "$image" "$line"
    found=1
  done < "$work/list"
  [ "$found" = 1 ] || printf '%s\tno OpenSSL library\n' "$image"
done | awk -F '\t' '!seen[$0]++'
