#!/usr/bin/env bash
# What each OpenSSH server says it has agreed on, and how often.
for name in only-mlkem768x25519 only-mlkem768nistp256 defaults-10-6 defaults-9-6 only-sha1 only-3des only-md5 only-sntrup761 mldsa-host-key; do
  echo "== $name"
  docker logs "$name" 2>&1 | grep -oE 'kex: (algorithm|host key algorithm|client->server cipher): .*|Unable to negotiate .* (no matching .*)' | sed -E 's/ \[preauth\]//; s/Unable to negotiate with [^:]*:/Unable to negotiate:/' | sort | uniq -c | sort -rn | head -12
done
