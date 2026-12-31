# point 4. usage: t4.sh SCRATCH ; runs alone, before and after alternate
S=$1; K=$S/srv/client
for r in 1 2 3; do for v in before after; do echo "## tunnel only, defaults, run $r, $v"; timeout 100 $S/bin/tunnel_pg-$v 2202 $K $S/d/t$v big two; done; done
for v in before after; do echo "## tunnel only, cancel, unread socket, $v"; timeout 100 $S/bin/tunnel_pg-$v 2202 $K $S/d/t$v cancel small sockstall big; done
for v in before after; do for p in 2211 2212; do [ $v$p = before2212 ] && continue
 : > $S/srv/$([ $p = 2211 ] && echo rekey || echo rekeysn).log
 echo "## RekeyLimit 10M, port $p, $v"; timeout 100 $S/bin/tunnel_pg-$v $p $K $S/d/t$v big two small sockstall; echo "key exchanges in the server log: $(grep -ac 'kex: algorithm:' $S/srv/$([ $p = 2211 ] && echo rekey || echo rekeysn).log)"; done; done
