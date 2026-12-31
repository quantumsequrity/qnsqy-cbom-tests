#!/bin/bash
# hostkeys.sh: boots an official cloud image in QEMU/KVM with different user data and looks which SSH host keys
# the machine has (from inside) and which ones it offers (from outside, with ssh-keyscan). README.md says what must come out.
# Environment: IMAGE  the image file        LOGIN  its default user
#              PATCH  diff of pull request 7426      WORK   an empty folder
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); port=2222; boots=0; measured=0; bad=0
planned_boots=15; planned=$((13*7 + 2*6 + 5))       # 7 checks in a boot that is asked from the start, 6 in a quiet one, 5 more
table=$WORK/table.md
ssh-keygen -q -t ecdsa -b 384 -N '' -C trial -f "$WORK/user"      # a key to sign in with, made for this run only

must() {      # WHAT GOT EXPECTED (a pattern): one check
  measured=$((measured+1))
  if [[ $2 == $3 ]]; then echo "ok   $1: ${2:-nothing}"; else bad=$((bad+1)); echo "BAD  $1: '${2:-nothing}' instead of '${3:-nothing}'"; fi
}
stop() { echo "STOP $1"; tail -n 40 "$d/console" | tr -d '\r'; exit 1; }
ask() {       # the host keys that port 22 offers now, in one line: ECDSA-384/SHA256:... RSA-4096/SHA256:...
  ssh-keyscan -T 4 -p $port -t rsa,ecdsa,ed25519 127.0.0.1 2> /dev/null |
    while read -r _ type key; do ssh-keygen -lf - <<< "$type $key"; done |
    awk '{gsub(/[()]/, "", $NF); print $NF "-" $1 "/" $2}' | sort | paste -sd' '
}
kinds() { tr ' ' '\n' | cut -d/ -f1 | paste -sd' '; }          # without the fingerprints
early() {     # asks from power-on on, until it got two answers. Not more: OpenSSH 9.8 and newer send a client away that asks too often
  local n=0 a
  while [ ! -e "$d/enough" ] && [ $n -lt 2 ]; do
    a=$(ask); [ -z "$a" ] || { n=$((n+1)); echo "$((SECONDS-on)) $a" >> "$d/early"; }
    sleep 1
  done
}
field() { sed -n "s/^FIELD $1 //p" "$d/facts"; }
prints() { awk '$1 == "KEY" {print $2 "/" $3}' "$WORK/$1/facts" | sort | paste -sd' '; }      # NAME: the keys on the disk in that boot

disk() { qemu-img create -q -f qcow2 -F "$3" -b "$2" "$WORK/$1.qcow2" 8G; }     # NAME FROM FORMAT: a new disk on top of FROM

boot() {      # NAME DISK INSTANCE-ID USER-DATA early|quiet: one boot from power-on to power-off
  d=$WORK/$1; mkdir "$d"; : > "$d/early"; boots=$((boots+1)); on=$SECONDS
  printf 'instance-id: %s\nlocal-hostname: trial\npublic-keys:\n  - %s\n' "$3" "$(cat "$WORK/user.pub")" > "$d/meta-data"
  cloud-localds --vendor-data="$here/vendor-data.sh" "$d/seed.img" "$4" "$d/meta-data"
  qemu-system-x86_64 -name "$1" -machine q35,accel=kvm -cpu host -smp 2 -m 2048 -display none \
    -drive file="$WORK/$2.qcow2",if=virtio,format=qcow2 -drive file="$d/seed.img",if=virtio,format=raw,readonly=on \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22 -device virtio-net-pci,netdev=net0 \
    -serial file:"$d/console" -serial file:"$d/report" -monitor unix:"$d/monitor",server=on,wait=off > "$d/qemu.log" 2>&1 &
  qemu=$!
  if [ "$5" = early ]; then early & asker=$!; else asker=; fi
  for i in $(seq 300); do grep -qs '^END' "$d/report" && break; kill -0 $qemu 2> /dev/null || stop "QEMU ended: $(cat "$d/qemu.log")"; sleep 1; done
  grep -q '^END' "$d/report" || stop "no report after 300 seconds"
  ready=$((SECONDS-on)); touch "$d/enough"; [ -z "$asker" ] || wait $asker
  tr -d '\r' < "$d/report" > "$d/facts"

  for i in 1 2 3; do offer=$(ask); [ -z "$offer" ] || break; sleep 2; done
  if ssh -i "$WORK/user" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
         -o ConnectTimeout=15 -p $port "$LOGIN@127.0.0.1" true 2> "$d/ssh.err" < /dev/null; then login=yes; else login=no; fi
  echo system_powerdown | socat - UNIX-CONNECT:"$d/monitor" > /dev/null
  for i in $(seq 120); do kill -0 $qemu 2> /dev/null || break; sleep 1; done
  kill -0 $qemu 2> /dev/null && stop "the machine does not shut down"
  wait $qemu

  keys=$(prints "$1" | kinds); status=$(field status); schema=$(field schema)
  order=$(awk -v o="$(field opened)" '$1 == "KEY" && $4 > n {n = $4} END {print !n ? "no key" : o == "never" ? "never opened" : n < o ? "before" : "after"}' "$d/facts")
  echo "::group::$1: what the machine wrote (cloud-init was done after $ready s)"
  echo "instance-id $3, user data $(basename "$4"), $5"
  tr -d '\r' < "$d/report"; echo "== from outside"; sed 's/^/offered after s: /' "$d/early"
  echo "offered at the end: ${offer:-nothing}"; echo "sign-in: $login $(tr -d '\r' < "$d/ssh.err" | tail -n 2 | paste -sd' ')"
  echo "::endgroup::"
}

look() {      # TITLE KEYS-ON-DISK OFFERED ORDER SIGN-IN STATUS SCHEMA: compares the last boot with what must come out
  local n=${d##*/} other=
  echo "== $1"
  must "$n: host keys on the disk" "$keys" "$2"
  must "$n: offered on port 22 at the end" "$(kinds <<< "$offer")" "$3"
  if [ -n "$asker" ]; then
    for k in $(cut -d' ' -f2- "$d/early"); do [[ " $offer " == *" $k "* ]] || other="$other $k"; done
    must "$n: another key offered before" "${other:-none}" none
  fi
  must "$n: keys written before or after port 22 opened" "$order" "$4"
  must "$n: sign-in" "$login" "$5"
  must "$n: cloud-init status" "$status" "$6"
  must "$n: cloud-init schema" "$schema" "$7"
  echo "| $1 | $keys | $(kinds <<< "$offer") | $order | $login | $status | $schema |" >> "$table"
}
shared() { local n=0 k; for k in $(prints "$1"); do [[ " $(prints "$2") " == *" $k "* ]] && n=$((n+1)); done; echo $n; }   # keys that two boots have in common

# ---- the image as it comes, and a copy with the two files of the pull request
u=$here/user-data; m=$WORK/mnt; mkdir "$m"
qemu-img convert -O raw "$IMAGE" "$WORK/patched.raw"
loop=$(sudo losetup -fP --show "$WORK/patched.raw"); sudo mount "${loop}p1" "$m"
echo "machine-id in the image: '$(head -c 40 "$m/etc/machine-id")'"
must "host keys in the image file" "$(find "$m/etc/ssh" -name 'ssh_host_*' | wc -l)" 0
(cd "$m/usr/lib/python3/dist-packages" && sudo git apply -v --include='cloudinit/*' "$PATCH") || exit 1
sudo umount "$m"; sudo losetup -d "$loop"
sed '/^ssh_deletekeys:/d' "$u/bootcmd.yaml" > "$WORK/without-deletekeys.yaml"
sed '/^ssh_genkeytypes:/d' "$u/bootcmd.yaml" > "$WORK/without-genkeytypes.yaml"

# ---- the boots
normal="ECDSA-256 ED25519-256 RSA-3072"; empty='ssh_genkeytypes: \[\] *'; unknown="*'ssh_genkeybits' was unexpected*"
# Ubuntu starts sshd with the first connection (ssh.socket), Debian starts it at boot (ssh.service)
if [ "$LOGIN" = ubuntu ]; then late=ECDSA-384; can=yes; else late=; can=no; fi

disk default "$IMAGE" qcow2
boot default default trial-a "$u/none.yaml" early
look "default settings" "$normal" "$normal" before yes done valid

disk issue-quiet "$IMAGE" qcow2
boot issue-quiet issue-quiet trial-b "$u/issue-workaround.yaml" quiet
look "workaround of the issue, nobody connects during the boot" ECDSA-384 "$late" after "$can" 'error*' "$empty"

disk issue-early "$IMAGE" qcow2
boot issue-early issue-early trial-c "$u/issue-workaround.yaml" early
look "workaround of the issue, a client connects during the boot" ECDSA-384 "" after no 'error*' "$empty"

boot issue-early-2 issue-early trial-c "$u/issue-workaround.yaml" early
look "the same machine, second boot" ECDSA-384 ECDSA-384 before yes 'degraded done' "$empty"

disk issue-used "$WORK/default.qcow2" qcow2
boot issue-used issue-used trial-d "$u/issue-workaround.yaml" quiet
look "workaround of the issue, image with host keys" "$normal" "" before no 'error*' "$empty"
must "issue-used: keys of the image that are still there" "$(shared default issue-used)" 3

disk bootcmd "$IMAGE" qcow2
boot bootcmd bootcmd trial-e "$u/bootcmd.yaml" early
look "bootcmd" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid

boot bootcmd-2 bootcmd trial-e "$u/bootcmd.yaml" early
look "bootcmd, second boot" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid
must "bootcmd-2: keys that are the same as in the first boot" "$(shared bootcmd bootcmd-2)" 2

boot bootcmd-new-id bootcmd trial-f "$u/bootcmd.yaml" early
look "bootcmd, new instance-id" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid
must "bootcmd-new-id: keys that are the same as before" "$(shared bootcmd bootcmd-new-id)" 0

disk bootcmd-used "$WORK/default.qcow2" qcow2
boot bootcmd-used bootcmd-used trial-g "$u/bootcmd.yaml" early
look "bootcmd, image with host keys" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid
must "bootcmd-used: keys of the image that are still there" "$(shared default bootcmd-used)" 0

disk bootcmd-sshd "$IMAGE" qcow2
boot bootcmd-sshd bootcmd-sshd trial-h "$u/bootcmd-with-sshd-settings.yaml" early
look "bootcmd with the sshd settings of the issue" ECDSA-384 ECDSA-384 before yes done valid

disk without-deletekeys "$IMAGE" qcow2
boot without-deletekeys without-deletekeys trial-i "$WORK/without-deletekeys.yaml" early
look "control: bootcmd without the line ssh_deletekeys" "ECDSA-256 RSA-3072" "ECDSA-256 RSA-3072" before yes done valid

disk without-genkeytypes "$IMAGE" qcow2
boot without-genkeytypes without-genkeytypes trial-j "$WORK/without-genkeytypes.yaml" early
look "control: bootcmd without the line ssh_genkeytypes" "ECDSA-384 ED25519-256 RSA-4096" "ECDSA-384 ED25519-256 RSA-4096" before yes done valid

disk request "$IMAGE" qcow2
boot request request trial-k "$u/request.yaml" early
look "ssh_genkeybits, cloud-init as released" "ECDSA-256 RSA-3072" "ECDSA-256 RSA-3072" before yes 'degraded done' "$unknown"

disk request-patched "$WORK/patched.raw" raw
boot request-patched request-patched trial-l "$u/request.yaml" early
look "ssh_genkeybits, with the patch of pull request 7426" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid

boot request-patched-new-id request-patched trial-m "$u/request.yaml" early
look "the same machine, new instance-id" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid

echo "versions in all boots: $(cat "$WORK"/*/facts | sed -n 's/^FIELD versions //p' | sort | uniq -c)"
echo "SUMMARY boots planned=$planned_boots measured=$boots, checks planned=$planned measured=$measured bad=$bad"
[ $boots = $planned_boots ] && [ $measured = $planned ] && [ $bad = 0 ]
