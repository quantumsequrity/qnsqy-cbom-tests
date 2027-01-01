#!/bin/bash
# hostkeys.sh: boots an official cloud image in QEMU/KVM with different user data and looks which SSH host keys
# the machine has (from inside) and which ones it offers (from outside, with ssh-keyscan). README.md says what must come out.
# Environment: IMAGE  the image file        LOGIN  its default user
#              PATCH  diff of pull request 7426      WORK   an empty folder
#              SOURCE empty: cloud-init stays as the image has it. Else a checkout of cloud-init, and CODE its name: it takes the place of the package
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); port=2222; boots=0; measured=0; bad=0
planned_boots=22; planned=$((8*2 + 13*7 + 1*6 + 8))   # 8 boots with 2 checks, 13 with 7, one with 6, and 8 single checks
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
  local i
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
series() {    # NAME TITLE early|quiet: four first boots with the workaround of the issue. sshd and runcmd run side by side here, so who is
              # faster decides about port 22. That is counted, not checked.
  local i closed=0 in=0 err=0 dir=0 tries=
  for i in 1 2 3 4; do
    disk "$1-$i" "$IMAGE" qcow2
    boot "$1-$i" "$1-$i" "trial-$1-$i" "$u/issue-workaround.yaml" "$3"
    echo "== $2, boot $i of 4"
    must "$1-$i: host keys on the disk" "$keys" ECDSA-384
    must "$1-$i: cloud-init schema" "$schema" "$empty"
    [ -n "$offer" ] || closed=$((closed+1)); [ $login = no ] || in=$((in+1)); [[ $status != error* ]] || err=$((err+1))
    grep -q 'Missing privilege separation directory: /run/sshd' "$d/facts" && dir=$((dir+1))
    tries="$tries $(awk '/sshd: no hostkeys available/ {n = $1} END {print n + 0}' "$d/facts")"
    echo "seen $1-$i: port 22 offers ${offer:-nothing}, sign-in $login, cloud-init status $status, starts of sshd that failed without a host key: ${tries##* }"
  done
  echo "| $2, 4 first boots | ECDSA-384 | nothing in $closed of 4 | sshd failed$tries times before the key was there | yes in $in of 4 | error in $err of 4, sshd -t in runcmd misses /run/sshd in $dir of 4 | $schema |" >> "$table"
}
shared() { local n=0 k; for k in $(prints "$1"); do [[ " $(prints "$2") " == *" $k "* ]] && n=$((n+1)); done; echo $n; }   # keys that two boots have in common

# ---- the image as it comes, or with other code of cloud-init in the place of the package's, and a copy with the two files of the pull request
u=$here/user-data; m=$WORK/mnt; mkdir "$m"
if [ -n "${SOURCE:-}" ]; then
  qemu-img convert -O raw "$IMAGE" "$WORK/source.raw"
  loop=$(sudo losetup -fP --show "$WORK/source.raw"); sudo mount "${loop}p1" "$m"; p=$m/usr/lib/python3/dist-packages/cloudinit
  echo "version in the image: $(grep -rhE '^(_PACKAGED_VERSION|_?[A-Z]*VERSION_?_?) *=' "$p/version.py" "$p/meson_versions.py" 2> /dev/null | paste -sd' ')"
  sudo rm -rf "$p" && sudo cp -r "$SOURCE/cloudinit" "$p" || exit 1
  printf 'UPSTREAM_VERSION = "%s"\nDOWNSTREAM_VERSION = "%s"\n' "$CODE" "$CODE" | sudo tee "$p/meson_versions.py" > /dev/null      # the one file that its build makes
  sudo umount "$m"; sudo losetup -d "$loop"
  qemu-img convert -O qcow2 "$WORK/source.raw" "$WORK/source.qcow2"; rm "$WORK/source.raw"; IMAGE=$WORK/source.qcow2
fi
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
disk default "$IMAGE" qcow2
boot default default trial-a "$u/none.yaml" early
look "default settings" "$normal" "$normal" before yes done valid

series issue-quiet "workaround of the issue, nobody connects during the boot" quiet
series issue-early "workaround of the issue, a client asks from power-on on" early
boot issue-again issue-early-4 trial-issue-early-4 "$u/issue-workaround.yaml" early
look "workaround of the issue, second boot" ECDSA-384 ECDSA-384 before yes 'degraded done' "$empty"

disk issue-used "$WORK/default.qcow2" qcow2
boot issue-used issue-used trial-d "$u/issue-workaround.yaml" quiet
look "workaround of the issue, image with host keys" "$normal" "" before no 'error*' "$empty"
must "issue-used: times that ssh-keygen asks Overwrite (y/n)?" "$(grep -c 'Overwrite (y/n)?' "$d/facts")" 1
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

disk bootcmd-files "$IMAGE" qcow2
boot bootcmd-files bootcmd-files trial-h "$u/bootcmd-and-write_files.yaml" early
look "bootcmd and the write_files part of the issue" "ECDSA-384 RSA-4096" ECDSA-384 before yes done valid

disk bootcmd-p384 "$IMAGE" qcow2
boot bootcmd-p384 bootcmd-p384 trial-n "$u/bootcmd-p384-only-and-write_files.yaml" early
look "the same, only the P-384 key" ECDSA-384 ECDSA-384 before yes done valid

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
look "the same, new instance-id" "ECDSA-384 RSA-4096" "ECDSA-384 RSA-4096" before yes done valid
must "request-patched-new-id: keys that are the same as before" "$(shared request-patched request-patched-new-id)" 0

echo "versions in all boots: $(cat "$WORK"/*/facts | sed -n 's/^FIELD versions //p' | sort | uniq -c)"
ran=$(cat "$WORK"/*/facts | sed -n 's/^FIELD code //p' | sort | uniq -c | awk '{print $2 ", " $1 " boots"}' | paste -sd' ')
package=$(sed -n 's/^FIELD versions cloud-init=\([^ ]*\).*/\1/p' "$WORK/default/facts")
case $ran in "${package%%-*},"*) package=${package%%-*};; esac   # Debian's cloud-init names its version without the "-1+deb13u1" of the package
must "the cloud-init that ran" "$ran" "${CODE:-$package}, $boots boots"
echo "SUMMARY boots planned=$planned_boots measured=$boots, checks planned=$planned measured=$measured bad=$bad"
[ $boots = $planned_boots ] && [ $measured = $planned ] && [ $bad = 0 ]
