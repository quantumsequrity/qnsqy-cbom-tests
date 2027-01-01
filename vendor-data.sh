#!/bin/sh
# Vendor data of the trial. It leaves a small service on the machine that writes to the second serial port
# what this boot did: names, sizes, fingerprints and times of the host keys, and what cloud-init and sshd say.
# It opens no private key and changes nothing of SSH or cloud-init. The image and the user data stay as they are.
cat > /usr/local/sbin/trial-report << 'EOF'
#!/bin/bash
exec >> /dev/ttyS1 2>&1
ssh_journal() { journalctl -b --no-pager -o short-unix -u ssh.socket -u ssh.service "$@"; }

if [ "$1" = stop ]; then                      # when the machine goes down: what sshd wrote after the report
  echo "== journal of ssh.socket and ssh.service after the report"
  ssh_journal --since "@$(cat /run/trial-report.end)" | tail -n 25
  echo LAST; exit 0
fi

cloud-init status --wait > /dev/null

echo "== versions"
dpkg-query -W -f '${Package} ${Version}\n' cloud-init openssh-server systemd
uname -r
echo "== cloud-init status --long"
cloud-init status --long | tee /run/trial-report.status; echo "exit code ${PIPESTATUS[0]}"
echo "== cloud-init schema --system"
cloud-init schema --system > /run/trial-report.schema 2>&1; schema=$?
cat /run/trial-report.schema; echo "exit code $schema"
echo "== ls -l /etc/ssh"
ls -l /etc/ssh
echo "== what the boot wrote about host keys"
journalctl -b --no-pager -o cat -u 'cloud-*' -u ssh.service | grep -E 'already exists|Overwrite|privilege separation|no hostkeys|Unable to load host key|Failed to run|Failed running|failed schema' | sort | uniq -c
echo "== order"
journalctl -b --no-pager -o short-unix -u 'cloud-*' -u ssh.socket -u ssh.service -u sshd-keygen.service -u sysinit.target -u sockets.target |
  grep -E 'systemd\[1\]: ' | grep -E 'Listening|Starting|Started|Finished|Reached|skipped|Failed|repeated' | head -n 60
echo "== state of the units now"
for u in ssh.socket ssh.service sshd-keygen.service; do echo "$u $(systemctl is-enabled $u 2>&1 | tail -n 1) $(systemctl is-active $u)"; done
echo "ssh.service is wanted by: $(systemctl show -p WantedBy --value ssh.service)"
echo "cloud-init-per: $(cat /var/lib/cloud/instance/sem/bootper.hostkeys.instance 2>&1 | tr '\t' ' ')"

echo "== for the script"
opened=$(ssh_journal | grep -m 1 -E 'Listening on ssh\.socket|Server listening on|Started ssh\.service' | cut -d' ' -f1)
echo "FIELD instance $(basename "$(readlink -f /var/lib/cloud/instance)")"
echo "FIELD versions $(dpkg-query -W -f '${Package}=${Version} ' cloud-init openssh-server)"
echo "FIELD code $(cloud-init --version 2>&1 | awk '{print $NF}')"
echo "FIELD status $(sed -n 's/^extended_status: //p' /run/trial-report.status)"
if [ $schema = 0 ]; then echo "FIELD schema valid"; else echo "FIELD schema $(sed -n 's/^.*schema errors: //p' /run/trial-report.schema | head -n 1)"; fi
echo "FIELD opened ${opened:-never}"
for f in /etc/ssh/ssh_host_*_key; do
  [ -e "$f" ] || continue
  set -- $(ssh-keygen -lf "$f.pub")           # size, fingerprint, comment, (TYPE)
  echo "KEY $(echo "${!#}" | tr -d '()')-$1 $2 $(python3 -I -c 'import os, sys; print("%.3f" % os.stat(sys.argv[1]).st_mtime)' "$f")"
done
date +%s > /run/trial-report.end
echo END
EOF
chmod 755 /usr/local/sbin/trial-report

cat > /etc/systemd/system/trial-report.service << 'EOF'
[Unit]
Description=Report of the trial to the second serial port
[Service]
Type=simple
RemainAfterExit=yes
ExecStart=/usr/local/sbin/trial-report
ExecStop=/usr/local/sbin/trial-report stop
[Install]
WantedBy=multi-user.target
EOF
mkdir -p /etc/systemd/system/multi-user.target.wants
ln -sf ../trial-report.service /etc/systemd/system/multi-user.target.wants/trial-report.service
systemctl start --no-block trial-report.service
