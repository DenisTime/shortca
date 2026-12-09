#!/usr/bin/env bash
# shortca behind cert-manager in a kind cluster, with chaos:
#   hack/kind-demo.sh up       cluster + Contour + cert-manager + shortca + a Certificate
#   hack/kind-demo.sh chaos    SIGKILL the shortca process every minute for CHAOS_MINUTES (default 6)
#                              while asserting the certificate never expires and keeps renewing
#   hack/kind-demo.sh down
# kubectl runs inside the kind node (docker exec), so the demo works even where
# the host cannot reach published Docker ports.
set -euo pipefail
CLUSTER=shortca-demo
NODE=$CLUSTER-control-plane
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$ROOT/.demo
CERT_MANAGER=${CERT_MANAGER:-v1.21.3}
CHAOS_MINUTES=${CHAOS_MINUTES:-6}
CONTOUR=${CONTOUR:-v1.33.8}

k() { docker exec -i "$NODE" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
log() { printf '%s  %s\n' "$(date -u +%H:%M:%S)" "$*"; }

up() {
  mkdir -p "$WORK"
  if ! kind get clusters | grep -qx "$CLUSTER"; then
    kind create cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" --wait 120s
  fi
  docker exec "$NODE" sysctl -qw net.ipv4.conf.all.arp_ignore=0
  log "building shortca:dev"
  docker build -q -t shortca:dev "$ROOT" >/dev/null
  kind load docker-image shortca:dev --name "$CLUSTER" >/dev/null

  log "installing Contour $CONTOUR and cert-manager $CERT_MANAGER"
  curl -fsSL "https://projectcontour.io/quickstart/$CONTOUR/contour.yaml" | k apply -f - >/dev/null
  curl -fsSL "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER/cert-manager.yaml" | k apply -f - >/dev/null
  k -n projectcontour rollout status deploy/contour --timeout=300s >/dev/null
  k -n projectcontour rollout status ds/envoy --timeout=300s >/dev/null
  k -n cert-manager rollout status deploy/cert-manager-webhook --timeout=300s >/dev/null

  log "CoreDNS: *.demo.test -> Contour's Envoy, so HTTP-01 works for real inside the cluster"
  k -n kube-system get cm coredns -o json | python3 -c '
import json, sys
cm = json.load(sys.stdin)
cf = cm["data"]["Corefile"]
rule = "    rewrite name regex (.+)\\.demo\\.test envoy.projectcontour.svc.cluster.local answer auto\n"
if "demo.test" not in cf:
    cf = cf.replace("    kubernetes cluster.local", rule + "    kubernetes cluster.local", 1)
cm["data"]["Corefile"] = cf
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
print(json.dumps(cm))' | k apply -f - >/dev/null
  k -n kube-system rollout restart deploy/coredns >/dev/null
  k -n kube-system rollout status deploy/coredns --timeout=120s >/dev/null

  log "External Account Binding: a fresh key for shortca (--require-eab) and for cert-manager's ClusterIssuer"
  eab=$(head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=')
  k create namespace shortca --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n shortca create secret generic shortca-eab --from-literal=keys="demo $eab" --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n cert-manager create secret generic shortca-eab-hmac --from-literal=secret="$eab" --dry-run=client -o yaml | k apply -f - >/dev/null

  log "deploying shortca"
  k apply -f - <"$ROOT/hack/kind/shortca.yaml" >/dev/null
  k -n shortca rollout status deploy/shortca --timeout=180s >/dev/null
  k -n shortca exec deploy/shortca -- /shortca root --state /state >"$WORK/root.pem"
  bundle=$(base64 -w0 <"$WORK/root.pem")
  for _ in $(seq 1 30); do
    sed "s|ROOT_CA_BUNDLE|$bundle|" "$ROOT/hack/kind/issuer.yaml" | k apply -f - >/dev/null 2>&1 && break
    sleep 3 # the cert-manager webhook may still be starting
  done
  log "waiting for the first certificate"
  k -n demo wait --for=condition=Ready certificate/app --timeout=300s >/dev/null
  log "ready: $(k -n demo get certificate app -o jsonpath='revision {.status.revision}, notAfter {.status.notAfter}')"
}

chaos() {
  local start end now next_kill=0 kills=0 expired=0 rev0 rev1 notafter
  rev0=$(k -n demo get certificate app -o jsonpath='{.status.revision}')
  start=$(date +%s)
  end=$((start + CHAOS_MINUTES * 60))
  log "chaos for $CHAOS_MINUTES minutes: the shortca process is SIGKILLed every 60s"
  while [ "$(date +%s)" -lt "$end" ]; do
    now=$(date +%s)
    notafter=$(k -n demo get certificate app -o jsonpath='{.status.notAfter}')
    if [ "$(date -d "$notafter" +%s)" -le "$now" ]; then
      expired=$((expired + 1))
      log "EXPIRED: the certificate's notAfter $notafter is in the past"
    fi
    if [ "$now" -ge "$next_kill" ]; then
      # A crash, not a shutdown: SIGKILL, so nothing in flight gets to finish
      # (deleting the pod would send SIGTERM and let shortca stop gracefully).
      # Then delete the dead pod, so the replacement starts at once instead of
      # waiting out kubelet's growing restart backoff.
      if docker exec "$NODE" pkill -9 -f '^/shortca serve'; then
        k -n shortca delete pod -l app=shortca --wait=false >/dev/null
        kills=$((kills + 1))
        log "killed shortca (#$kills); certificate revision $(k -n demo get certificate app -o jsonpath='{.status.revision}'), notAfter $notafter"
      fi
      next_kill=$((now + 60))
    fi
    sleep 5
  done
  k -n shortca rollout status deploy/shortca --timeout=120s >/dev/null
  rev1=$(k -n demo get certificate app -o jsonpath='{.status.revision}')
  k -n shortca exec deploy/shortca -- /shortca root --state /state >"$WORK/root-after.pem"
  k -n demo get secret app-tls -o jsonpath='{.data.tls\.crt}' | base64 -d >"$WORK/app.pem"
  awk 'BEGIN{n=0} /BEGIN CERT/{n++} {print > ("'"$WORK"'/app-" n ".pem")}' "$WORK/app.pem"
  openssl verify -CAfile "$WORK/root.pem" -untrusted "$WORK/app-2.pem" "$WORK/app-1.pem" >/dev/null
  log "summary: CA killed $kills times; revisions $rev0 -> $rev1 ($((rev1 - rev0)) renewals); expired observations: $expired"
  log "the served chain verifies against the original root: yes"
  local ok=1
  [ "$expired" -eq 0 ] || { log "FAIL: the certificate expired during chaos"; ok=0; }
  [ $((rev1 - rev0)) -ge 3 ] || { log "FAIL: fewer than 3 renewals"; ok=0; }
  cmp -s "$WORK/root.pem" "$WORK/root-after.pem" || { log "FAIL: the root changed across restarts"; ok=0; }
  [ "$ok" -eq 1 ] && log "PASS: never expired, kept renewing, same root"
  [ "$ok" -eq 1 ]
}

down() { kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig"; rm -rf "$WORK"; }

case "${1:-}" in
  up) up ;;
  chaos) chaos ;;
  down) down ;;
  *) echo "usage: $0 up|chaos|down" >&2; exit 1 ;;
esac
