#!/bin/bash
# Trial for linkerd/linkerd2 issue 15887 and pull request 15888.
# Needs: a cluster in KUBECONFIG, kubectl, helm, jq, openssl, cmctl, and
#   L5D_EDGE  the released edge CLI
#   L5D_PR    the CLI built from the pull request
#   DOC       automatically-rotating-control-plane-tls-credentials.md of linkerd/website
#   CM_OLD, CM_NEW  cert-manager.yaml of a version before 1.22 and of 1.22
#   TM_CHART  arguments of helm for the chart of trust-manager
#   GATEWAY   standard-install.yaml of the Gateway API
#   INSTALL_SET  more arguments for "linkerd install", may be empty
set -u
planned=0; good=0; bad=0
want() { # name expected actual
  planned=$((planned+1))
  if [ "$2" = "$3" ]; then good=$((good+1)); echo "CASE ok   $1: $3"; else bad=$((bad+1)); echo "CASE BAD  $1: expected '$2', got '$3'"; fi; }
title() { echo; echo "######## $*"; }
retry() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 2; done; return 1; }
die() { echo "STOPPED: $*"; summary; exit 1; }
summary() { echo; echo "SUMMARY planned=29 measured=$planned ok=$good bad=$bad"; }

# The Nth yaml document block of the documentation that names $1 and $2, unchanged.
doc() { awk -v a="$1" -v b="$2" '/^kubectl apply -f - <<EOF/{on=1;t="";next} on&&/^EOF$/{on=0; if(index(t,a)&&index(t,b)){printf "%s",t; exit}} on{t=t $0 "\n"}' "$DOC"; }

secret() { kubectl get secret -n "$1" "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d; }
curve() { openssl x509 -noout -text | sed -n 's/.*ASN1 OID: //p'; }
sigalg() { openssl x509 -noout -text | sed -n 's/.*Signature Algorithm: //p' | head -1; }
serial() { secret "$1" "$2" | openssl x509 -noout -serial; }
bundle() { kubectl get cm -n linkerd linkerd-identity-trust-roots -o jsonpath='{.data.ca-bundle\.crt}'; }
anchors() { bundle | grep -c BEGIN; }
renew() { # namespace name
  local old; old=$(serial "$1" "$2"); cmctl renew -n "$1" "$2"
  for _ in $(seq 60); do [ "$(serial "$1" "$2")" != "$old" ] && return 0; sleep 1; done; return 1; }
show() { for x in "cert-manager linkerd-trust-anchor" "linkerd linkerd-identity-issuer"; do set -- $x
  echo "  $2: key $(secret $1 $2 | curve), signed with $(secret $1 $2 | sigalg)"; done; echo "  anchors in the bundle: $(anchors)"; }
wait_cm() { kubectl rollout status -n cert-manager deploy --timeout=180s >/dev/null || die "cert-manager is not ready"; }

algo() { # cli : result of the two checks about the algorithm
  local o; o=$("$1" check --wait 20s 2>&1)
  echo "$o" | grep -A2 -E "supported crypto algorithm" | sed 's/^/    /' >&2
  local a i; a=$(echo "$o" | grep -c "√ trust anchors are using supported crypto algorithm"); i=$(echo "$o" | grep -c "√ issuer cert is using supported crypto algorithm")
  echo "anchor=$a issuer=$i"; }

pod() { kubectl get pod -n app -l app="$1" --field-selector=status.phase=Running --sort-by=.metadata.creationTimestamp -o json | jq -r '[.items[]|select(.metadata.deletionTimestamp==null)]|last|.metadata.name'; }
leaf() { # app : the certificate that the proxy uses now
  "$L5D_EDGE" identity -n app "$(pod "$1")" 2>/dev/null | sed -n 's/^ *Signature Algorithm: //p;s/^ *Public Key Algorithm: /key /p;s/^ *Public-Key: //p' | sort -u | tr '\n' ' '; }
handshake() { # group, cipher and chain that the proxy of "web" offers to a TLS client in the cluster
  local ip o; ip=$(kubectl get pod -n app "$(pod web)" -o jsonpath='{.status.podIP}'); bundle > /tmp/anchors.pem
  kubectl exec -i -n plain deploy/probe -- sh -c 'cat > /tmp/a.pem' < /tmp/anchors.pem
  o=$(kubectl exec -n plain deploy/probe -- sh -c "timeout 5 openssl s_client -connect $ip:80 -servername default.app.serviceaccount.identity.linkerd.cluster.local -CAfile /tmp/a.pem -showcerts </dev/null 2>&1")
  echo "$o" | grep -E "Negotiated TLS1.3 group|Cipher is|Verif(y|ication)|^ +[0-9] s:|a:PKEY" | sort -u | sed 's/^/    /' >&2
  echo "$o" | sed -n 's/^Negotiated TLS1.3 group: //p' | head -1; }
mtls() { # does the proxy of the client reach "web" with mutual TLS now? counts new requests with tls="true"
  local c a b; c=$(pod client)
  count() { "$L5D_EDGE" diagnostics proxy-metrics -n app "pod/$c" 2>/dev/null | grep '^response_total{direction="outbound"' | grep 'tls="true"' | grep 'server_id="default.app.serviceaccount.identity' | grep 'status_code="200"' | awk '{s+=$NF} END{print s+0}'; }
  a=$(count); sleep 4; b=$(count); echo "    requests with tls=\"true\" and the identity of web: $a, then $b" >&2
  [ "$b" -gt "$a" ] && echo yes || echo no; }
failures() { kubectl logs -n app "$(pod client)" -c client --tail=-1 | grep -c -v '^200$'; }
injected() { [ "$(kubectl get pod -n app -o json | jq '[.items[]|select(.metadata.deletionTimestamp==null)|select([.spec.containers[],.spec.initContainers[]?]|any(.name=="linkerd-proxy")|not)]|length')" = 0 ]; }
# Right after its own restart the injector can be missed, and the pod then starts without a proxy: restart until all have one.
restart_apps() { for _ in 1 2 3 4; do sleep 8; kubectl rollout restart -n app deploy >/dev/null; kubectl rollout status -n app deploy --timeout=180s >/dev/null || die "the pods do not come back"; injected && { sleep 5; return 0; }; echo "  a pod came up without a proxy, once more"; done; die "no proxy in the pods"; }
restart_l5d() { kubectl rollout restart -n linkerd deploy >/dev/null; kubectl rollout status -n linkerd deploy --timeout=240s >/dev/null || die "the control plane does not come back"; }
state() { # label expected-edge expected-pr
  show
  want "$1, linkerd check, released edge" "$2" "$(algo "$L5D_EDGE")"
  want "$1, linkerd check, pull request" "$3" "$(algo "$L5D_PR")"; }
OK="anchor=1 issuer=1"

title "0. versions"
"$L5D_EDGE" version --client; "$L5D_PR" version --client; kubectl version | grep Server; cmctl version --client | head -1 | cut -c1-90

title "1. cert-manager before 1.22, certificates of the documentation unchanged"
kubectl create namespace linkerd
kubectl apply --server-side -f "$GATEWAY" >/dev/null
kubectl apply -f "$CM_OLD" >/dev/null; wait_cm
kubectl get deploy -n cert-manager cert-manager -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
helm install trust-manager $TM_CHART --namespace cert-manager --set app.trust.namespace=cert-manager --set defaultPackage.enabled=false --wait --timeout 3m | head -3
doc "kind: Issuer" "linkerd-trust-root-issuer" | retry 30 kubectl apply -f - || die "issuer"
doc "kind: Certificate" "name: linkerd-trust-anchor" > /tmp/anchor.yaml; doc "kind: ClusterIssuer" "linkerd-identity-issuer" > /tmp/ci.yaml
doc "kind: Certificate" "name: linkerd-identity-issuer" > /tmp/issuer.yaml; doc "kind: Bundle" "linkerd-identity-trust-roots" > /tmp/bundle.yaml
grep -A3 privateKey /tmp/anchor.yaml /tmp/issuer.yaml
kubectl apply -f /tmp/anchor.yaml; kubectl wait -n cert-manager certificate/linkerd-trust-anchor --for=condition=Ready --timeout=60s
kubectl apply -f /tmp/ci.yaml -f /tmp/issuer.yaml; kubectl wait -n linkerd certificate/linkerd-identity-issuer --for=condition=Ready --timeout=60s
previous() { kubectl -n cert-manager get secret linkerd-trust-anchor -o json | jq '{apiVersion: .apiVersion, kind: .kind, metadata: {name: "linkerd-previous-anchor", namespace: .metadata.namespace}, type: .type, data: .data}' | kubectl apply -f -; }
previous; retry 30 kubectl apply -f /tmp/bundle.yaml
want "curve of the issuer with the old cert-manager" prime256v1 "$(secret linkerd linkerd-identity-issuer | curve)"

title "2. Linkerd, released edge, as in the documentation"
kubectl label namespace linkerd linkerd.io/is-control-plane=true
"$L5D_EDGE" install --crds | kubectl apply -f - >/dev/null
"$L5D_EDGE" install --set identity.externalCA=true --set identity.issuer.scheme=kubernetes.io/tls ${INSTALL_SET:-} | kubectl apply -f - >/dev/null
kubectl rollout status -n linkerd deploy --timeout=300s || { kubectl get pods -n linkerd; die "the control plane does not start"; }
kubectl create namespace plain; kubectl create namespace app; kubectl annotate namespace app linkerd.io/inject=enabled
kubectl create deploy probe -n plain --image="$APP_IMAGE" -- sleep 100000
kubectl create deploy web -n app --image="$APP_IMAGE"; kubectl expose deploy web -n app --port=80
kubectl create deploy client -n app --image="$APP_IMAGE" -- sh -c 'while :; do curl -s -m 5 -o /dev/null -w "%{http_code}\n" http://web.app; sleep 0.2; done'
kubectl patch deploy client -n app --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/name","value":"client"}]' >/dev/null
kubectl rollout status -n app deploy --timeout=180s; kubectl rollout status -n plain deploy --timeout=60s; sleep 8; injected || restart_apps
state "P-256 issuer and anchor" "$OK" "$OK"
want "P-256, mutual TLS between two pods" yes "$(mtls)"
want "P-256, negotiated group" X25519MLKEM768 "$(handshake)"
echo "  leaf: $(leaf web)"
want "control: a foreign anchor does not verify the proxy" no "$(openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /dev/null -subj /CN=root.linkerd.cluster.local -days 1 2>/dev/null > /tmp/f.pem; kubectl exec -i -n plain deploy/probe -- sh -c 'cat > /tmp/f.pem' < /tmp/f.pem; ip=$(kubectl get pod -n app "$(pod web)" -o jsonpath='{.status.podIP}'); kubectl exec -n plain deploy/probe -- sh -c "timeout 5 openssl s_client -connect $ip:80 -servername default.app.serviceaccount.identity.linkerd.cluster.local -CAfile /tmp/f.pem </dev/null 2>&1" | grep -q 'Verify return code: 0' && echo yes || echo no)"

title "3. cert-manager 1.22, nothing else changed"
kubectl apply -f "$CM_NEW" >/dev/null; wait_cm; sleep 5
kubectl get deploy -n cert-manager cert-manager -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
want "the upgrade alone keeps the old issuer key" prime256v1 "$(secret linkerd linkerd-identity-issuer | curve)"

title "4. the issuer is renewed while the pods run: P-384 under the old P-256 anchor"
before=$(failures); oldweb=$(pod web); renew linkerd linkerd-identity-issuer || die "no renewal"
want "curve of the renewed issuer" secp384r1 "$(secret linkerd linkerd-identity-issuer | curve)"
echo "  waiting for the identity service to load it"; retry 60 sh -c '[ "$(kubectl get events -n linkerd --field-selector reason=IssuerUpdated -o name | wc -l)" -gt 0 ]' ; kubectl get events -n linkerd --field-selector reason=IssuerUpdated --no-headers | tail -2
state "P-384 issuer, P-256 anchor" "anchor=1 issuer=0" "$OK"
want "old pods, mutual TLS after the renewal" yes "$(mtls)"
kubectl rollout restart -n app deploy/web >/dev/null; kubectl rollout status -n app deploy/web --timeout=180s >/dev/null; injected || die "no proxy in web"; sleep 5
want "new web pod with a certificate of the P-384 issuer, old client pod, mutual TLS" yes "$(mtls)"
want "new web pod, negotiated group" X25519MLKEM768 "$(handshake)"
echo "  leaf: $(leaf web)"
want "failed requests of the client during step 4" 0 "$(( $(failures) - before ))"
"$L5D_EDGE" upgrade > /tmp/u1 2> /tmp/e1; want "linkerd upgrade, released edge, exit code" 1 $?; grep -m2 -v '^$' /tmp/e1
"$L5D_PR" upgrade > /tmp/u2 2> /tmp/e2; want "linkerd upgrade, pull request, exit code" 0 $?; grep -m2 -v '^$' /tmp/e2

title "5. what works today with the released edge: size 256 on the issuer, then a renewal"
kubectl patch certificate -n linkerd linkerd-identity-issuer --type=merge -p '{"spec":{"privateKey":{"size":256}}}'
retry 30 sh -c '[ "$(kubectl get secret -n linkerd linkerd-identity-issuer -o jsonpath="{.data.tls\.crt}" | base64 -d | openssl x509 -noout -text | grep -c prime256v1)" = 1 ]' || renew linkerd linkerd-identity-issuer
state "issuer with size 256" "$OK" "$OK"
kubectl patch certificate -n linkerd linkerd-identity-issuer --type=json -p '[{"op":"remove","path":"/spec/privateKey/size"}]'
retry 30 sh -c '[ "$(kubectl get secret -n linkerd linkerd-identity-issuer -o jsonpath="{.data.tls\.crt}" | base64 -d | openssl x509 -noout -text | grep -c secp384r1)" = 1 ]' || renew linkerd linkerd-identity-issuer
echo "  back to the documentation: $(secret linkerd linkerd-identity-issuer | curve)"

title "6. a new P-384 trust anchor beside the old one, steps 1 to 7 of the documentation"
before=$(failures); renew cert-manager linkerd-trust-anchor || die "no renewal"; retry 30 sh -c '[ "$(kubectl get cm -n linkerd linkerd-identity-trust-roots -o jsonpath="{.data.ca-bundle\.crt}" | grep -c BEGIN)" = 2 ]'
want "curve of the new anchor" secp384r1 "$(secret cert-manager linkerd-trust-anchor | curve)"
want "anchors in the bundle" 2 "$(anchors)"
# linkerd check takes the anchors from ca.crt of the issuer Secret, not from the bundle, so it does not see the new one yet
state "two anchors, P-384 issuer of the old one" "anchor=1 issuer=0" "$OK"
want "pods that know only the old anchor, mutual TLS" yes "$(mtls)"
want "failed requests of the client so far in step 6" 0 "$(( $(failures) - before ))"
restart_l5d; restart_apps
renew linkerd linkerd-identity-issuer || die "no renewal"; restart_l5d; restart_apps
want "all restarted, issuer of the new anchor, mutual TLS" yes "$(mtls)"
want "same, negotiated group" X25519MLKEM768 "$(handshake)"
echo "  leaf: $(leaf web)"
previous; retry 30 sh -c '[ "$(kubectl get cm -n linkerd linkerd-identity-trust-roots -o jsonpath="{.data.ca-bundle\.crt}" | grep -c BEGIN)" = 1 ]'; restart_l5d; restart_apps
state "only P-384" "anchor=0 issuer=0" "$OK"
want "only P-384, mutual TLS" yes "$(mtls)"
echo; echo "whole linkerd check, pull request, at the end:"; "$L5D_PR" check 2>&1 | grep -E "^(×|‼|Status)|^ *(×|‼)" | head
summary; [ "$bad" = 0 ]
