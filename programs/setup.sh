# servers: OpenSSH 9.6p1 built from V_9_6_P1 on Ubuntu 24.04 (OpenSSL 3.0.13), host processes on 127.0.0.1
S=$1; O=$S/ossh/openssh-portable-V_9_6_P1; D=$S/srv
mkdir -p /opt/ossh96/empty; id sshd >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin sshd
id tun >/dev/null 2>&1 || useradd -m -s /bin/bash -p '*' tun
K=$O/ssh-keygen
[ -f client ] || { $K -q -t ed25519 -N '' -f client; for t in ed25519 rsa ecdsa; do $K -q -t $t -N '' -f host_$t; done; $K -q -t ed25519 -N '' -f ca
 $K -q -s ca -I host -h -n 127.0.0.1 host_ed25519.pub; }
mkdir -p ~tun/.ssh; cp client.pub ~tun/.ssh/authorized_keys; chown -R tun ~tun/.ssh; chmod 700 ~tun/.ssh; chmod 600 ~tun/.ssh/authorized_keys
mk(){ n=$1; p=$2; shift 2; { echo "Port $p"; echo "ListenAddress 127.0.0.1"; echo "PidFile $D/$n.pid"; echo "LogLevel DEBUG2"; echo "UsePAM no"; echo "PasswordAuthentication no"; echo "Subsystem sftp internal-sftp"; printf '%s\n' "$@"; } > $n.conf; }
H="HostKey $D/host_ed25519"
mk sntrup 2201 "$H" "KexAlgorithms sntrup761x25519-sha512@openssh.com"
mk default 2202 "$H" "HostKey $D/host_rsa" "HostKey $D/host_ecdsa"
mk old 2203 "HostKey $D/host_rsa" "KexAlgorithms diffie-hellman-group14-sha1,diffie-hellman-group1-sha1" "Ciphers aes128-cbc" "MACs hmac-sha1" "HostKeyAlgorithms ssh-rsa" "PubkeyAcceptedAlgorithms +ssh-rsa"
mk g1 2204 "HostKey $D/host_rsa" "KexAlgorithms diffie-hellman-group1-sha1" "Ciphers aes128-cbc" "MACs hmac-sha1" "HostKeyAlgorithms ssh-rsa"
mk g16 2205 "$H" "KexAlgorithms diffie-hellman-group16-sha512"
mk cert 2206 "$H" "HostCertificate $D/host_ed25519-cert.pub"
mk certonly 2207 "$H" "HostCertificate $D/host_ed25519-cert.pub" "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com"
mk nothing 2208 "$H" "Ciphers aes256-gcm@openssh.com" "KexAlgorithms sntrup761x25519-sha512@openssh.com" "MACs umac-64@openssh.com" "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com" "HostCertificate $D/host_ed25519-cert.pub"
mk rekey 2211 "$H" "RekeyLimit 10M"
mk rekeysn 2212 "$H" "KexAlgorithms sntrup761x25519-sha512@openssh.com" "RekeyLimit 10M"
for n in sntrup default old g1 g16 cert certonly nothing rekey rekeysn; do [ -f $n.pid ] && kill $(cat $n.pid) 2>/dev/null; sleep 0.1; $O/sshd -t -f $D/$n.conf && $O/sshd -f $D/$n.conf -E $D/$n.log; done
