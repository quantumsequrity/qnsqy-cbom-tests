# points 1 and 2: SQLite over SSH and PostgreSQL through the tunnel, both builds, each server
S=$1; K=$S/srv/client; export DBX_SQLITE_WORKER_PATH=$S/bin/dbx-sqlite-worker
rm -rf $S/d; mkdir -p $S/d
for p in 2201:sntrup-only 2205:group16-only 2203:old-offer 2204:group1-only 2202:defaults 2206:hostcert-beside-key 2207:hostcert-only; do for v in ${2:-before after}; do
 echo "## ${p#*:} (port ${p%:*}) $v"
 timeout 60 $S/bin/sqlite_ssh-$v ${p%:*} $K $S/d/$v-l-$p 2>&1 | cut -c1-1500
 timeout 60 $S/bin/tunnel_pg-$v ${p%:*} $K $S/d/$v-t-$p small 2>&1 | cut -c1-1500
done; done
