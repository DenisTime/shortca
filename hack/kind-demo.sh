#!/usr/bin/env bash
# shortca behind cert-manager in a kind cluster, with chaos:
#   hack/kind-demo.sh up       kind + Contour + cert-manager + BIND + shortca, and two Certificates:
#                              app.demo.test (http-01) and *.demo.test (dns-01, written into BIND)
#   hack/kind-demo.sh chaos    SIGKILL shortca for CHAOS_MINUTES (default 8) while asserting that
#                              both certificates keep renewing and never expire
#   hack/kind-demo.sh down
# MODE=single (default): one replica with its state on a volume, killed every 60 s.
# MODE=ha: three replicas on PostgreSQL, a random one killed every 20 s.
# kubectl runs inside the kind node (docker exec), so the demo works even where
# the host cannot reach published Docker ports.
set -euo pipefail
CLUSTER=shortca-demo
NODE=$CLUSTER-control-plane
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$ROOT/.demo
CERT_MANAGER=${CERT_MANAGER:-v1.21.3}
CHAOS_MINUTES=${CHAOS_MINUTES:-8} # the wildcard renews every ~2.3 minutes; 8 gives it 3 renewals
CONTOUR=${CONTOUR:-v1.33.8}
CERTS="app wild" # app.demo.test through http-01, *.demo.test through dns-01
# MODE=single: one replica, state on a volume; a SIGKILL every 60 s.
# MODE=ha: three replicas on PostgreSQL; a random replica SIGKILLed every 20 s.
MODE=${MODE:-single}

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

  log "BIND for demo.test (dns-01): a fresh TSIG key for it and for cert-manager's rfc2136 solver"
  tsig=$(head -c 32 /dev/urandom | base64 -w0)
  k create namespace dns --dry-run=client -o yaml | k apply -f - >/dev/null
  # kubectl runs inside the node, so the file content goes in as a literal.
  k -n dns create secret generic bind-tsig --from-literal=tsig.conf="key \"acme-key\" { algorithm hmac-sha256; secret \"$tsig\"; };" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n cert-manager create secret generic bind-tsig-cm --from-literal=secret="$tsig" --dry-run=client -o yaml | k apply -f - >/dev/null
  k apply -f - <"$ROOT/hack/kind/bind.yaml" >/dev/null
  k -n dns rollout restart deploy/bind >/dev/null # BIND reads the TSIG key only at start; a rerun of up changes it
  k -n dns rollout status deploy/bind --timeout=180s >/dev/null
  bind_ip=$(k -n dns get svc bind -o jsonpath='{.spec.clusterIP}')
  # The demo.test zone is not delegated anywhere, so cert-manager's
  # propagation check must ask BIND directly.
  if ! k -n cert-manager get deploy cert-manager -o jsonpath='{.spec.template.spec.containers[0].args}' | grep -q dns01-recursive-nameservers-only; then
    k -n cert-manager patch deploy cert-manager --type=json -p "[
      {\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args/-\",\"value\":\"--dns01-recursive-nameservers-only\"},
      {\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/args/-\",\"value\":\"--dns01-recursive-nameservers=$bind_ip:53\"}]" >/dev/null
    k -n cert-manager rollout status deploy/cert-manager --timeout=180s >/dev/null
  fi

  log "External Account Binding: a fresh key for shortca (--require-eab) and for cert-manager's ClusterIssuer"
  eab=$(head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=')
  k create namespace shortca --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n shortca create secret generic shortca-eab --from-literal=keys="demo $eab" --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n cert-manager create secret generic shortca-eab-hmac --from-literal=secret="$eab" --dry-run=client -o yaml | k apply -f - >/dev/null

  echo "$MODE" >"$WORK/mode"
  if [ "$MODE" = ha ]; then
    log "HA: PostgreSQL, a key-encryption key, and three shortca replicas"
    local pw url
    pw=$(head -c 24 /dev/urandom | base64 -w0 | tr '+/' '-_')
    url="postgres://shortca@postgres.shortca.svc:5432/shortca?sslmode=disable" # the password is PGPASSWORD
    # The password and the key-encryption key go in through stdin (printf is
    # a shell builtin), never as an argument any process list would show.
    printf %s "$pw" | k -n shortca create secret generic shortca-db --from-file=password=/dev/stdin --from-literal=url="$url" \
      --dry-run=client -o yaml | k apply -f - >/dev/null
    head -c 32 /dev/urandom | base64 -w0 | k -n shortca create secret generic shortca-kek --from-file=kek=/dev/stdin \
      --dry-run=client -o yaml | k apply -f - >/dev/null
    k apply -f - <"$ROOT/hack/kind/postgres.yaml" >/dev/null
    k -n shortca rollout status statefulset/postgres --timeout=180s >/dev/null
    k apply -f - <"$ROOT/hack/kind/shortca-ha.yaml" >/dev/null
    k -n shortca rollout status deploy/shortca --timeout=180s >/dev/null
    k -n shortca exec deploy/shortca -- /shortca root --database-url "$url" --kek-file /kek/kek >"$WORK/root.pem"
  else
    log "deploying shortca"
    k apply -f - <"$ROOT/hack/kind/shortca.yaml" >/dev/null
    k -n shortca rollout status deploy/shortca --timeout=180s >/dev/null
    k -n shortca exec deploy/shortca -- /shortca root --state /state >"$WORK/root.pem"
  fi
  bundle=$(base64 -w0 <"$WORK/root.pem")
  for _ in $(seq 1 30); do
    sed -e "s|ROOT_CA_BUNDLE|$bundle|" -e "s|BIND_ADDRESS|$bind_ip:53|" "$ROOT/hack/kind/issuer.yaml" | k apply -f - >/dev/null 2>&1 && break
    sleep 3 # the cert-manager webhook may still be starting
  done
  log "waiting for the first certificates: app.demo.test (http-01) and *.demo.test (dns-01)"
  for c in $CERTS; do
    k -n demo wait --for=condition=Ready "certificate/$c" --timeout=300s >/dev/null
    log "ready: $c, $(k -n demo get certificate "$c" -o jsonpath='revision {.status.revision}, notAfter {.status.notAfter}')"
  done
}

# kill_one SIGKILLs shortca: the one process (single), or one replica chosen
# at random (ha; all replicas share the node, so it goes by container, not
# by process name). Sets victim.
kill_one() {
  local cid pid
  if [ "$1" = ha ]; then
    cid=$(docker exec "$NODE" crictl ps --name '^shortca$' --state running -q | shuf -n1)
    [ -n "$cid" ] || return 1
    pid=$(docker exec "$NODE" crictl inspect --output go-template --template '{{.info.pid}}' "$cid")
    victim=$(docker exec "$NODE" crictl inspect --output go-template --template '{{index .status.labels "io.kubernetes.pod.name"}}' "$cid")
    docker exec "$NODE" kill -9 "$pid" || return 1
    k -n shortca delete pod "$victim" --wait=false >/dev/null
    return 0
  fi
  victim=shortca
  docker exec "$NODE" pkill -9 -f '^/shortca serve' || return 1
  k -n shortca delete pod -l app=shortca --wait=false >/dev/null
}

chaos() {
  local start end now next_kill=0 kills=0 ok=1 c notafter
  declare -A rev0 expired
  for c in $CERTS; do
    rev0[$c]=$(k -n demo get certificate "$c" -o jsonpath='{.status.revision}')
    expired[$c]=0
  done
  local mode every
  mode=$(cat "$WORK/mode" 2>/dev/null || echo single)
  every=60
  [ "$mode" = ha ] && every=20
  start=$(date +%s)
  end=$((start + CHAOS_MINUTES * 60))
  if [ "$mode" = ha ]; then
    log "chaos for $CHAOS_MINUTES minutes: a random one of the 3 shortca replicas is SIGKILLed every ${every}s"
  else
    log "chaos for $CHAOS_MINUTES minutes: the shortca process is SIGKILLed every ${every}s"
  fi
  while [ "$(date +%s)" -lt "$end" ]; do
    now=$(date +%s)
    for c in $CERTS; do
      notafter=$(k -n demo get certificate "$c" -o jsonpath='{.status.notAfter}')
      if [ "$(date -d "$notafter" +%s)" -le "$now" ]; then
        expired[$c]=$(( ${expired[$c]} + 1 ))
        log "EXPIRED: $c's notAfter $notafter is in the past"
      fi
    done
    if [ "$now" -ge "$next_kill" ]; then
      # A crash, not a shutdown: SIGKILL, so nothing in flight gets to finish
      # (deleting the pod would send SIGTERM and let shortca stop gracefully).
      # Then delete the dead pod, so the replacement starts at once instead of
      # waiting out kubelet's growing restart backoff.
      if kill_one "$mode"; then
        kills=$((kills + 1))
        log "killed $victim (#$kills); revisions: app $(k -n demo get certificate app -o jsonpath='{.status.revision}'), wild $(k -n demo get certificate wild -o jsonpath='{.status.revision}')"
      fi
      next_kill=$((now + every))
    fi
    sleep 5
  done
  k -n shortca rollout status deploy/shortca --timeout=120s >/dev/null
  if [ "$mode" = ha ]; then
    k -n shortca exec deploy/shortca -- /shortca root --database-url "$(k -n shortca get secret shortca-db -o jsonpath='{.data.url}' | base64 -d)" \
      --kek-file /kek/kek >"$WORK/root-after.pem"
  else
    k -n shortca exec deploy/shortca -- /shortca root --state /state >"$WORK/root-after.pem"
  fi
  cmp -s "$WORK/root.pem" "$WORK/root-after.pem" || { log "FAIL: the root changed across restarts"; ok=0; }
  for c in $CERTS; do
    local rev1
    rev1=$(k -n demo get certificate "$c" -o jsonpath='{.status.revision}')
    k -n demo get secret "$c-tls" -o jsonpath='{.data.tls\.crt}' | base64 -d >"$WORK/$c.pem"
    awk 'BEGIN{n=0} /BEGIN CERT/{n++} {print > ("'"$WORK"'/'"$c"'-" n ".pem")}' "$WORK/$c.pem"
    openssl verify -CAfile "$WORK/root.pem" -untrusted "$WORK/$c-2.pem" "$WORK/$c-1.pem" >/dev/null || { log "FAIL: $c's chain does not verify"; ok=0; }
    log "summary $c: CA killed $kills times; revisions ${rev0[$c]} -> $rev1 ($(( rev1 - ${rev0[$c]} )) renewals); expired observations: ${expired[$c]}"
    [ "${expired[$c]}" -eq 0 ] || { log "FAIL: $c expired during chaos"; ok=0; }
    [ $(( rev1 - ${rev0[$c]} )) -ge 3 ] || { log "FAIL: $c renewed fewer than 3 times"; ok=0; }
  done
  [ "$ok" -eq 1 ] && log "PASS: both certificates never expired, kept renewing, chains verify against the same root"
  [ "$ok" -eq 1 ]
}

down() { kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig"; rm -rf "$WORK"; }

case "${1:-}" in
  up) up ;;
  chaos) chaos ;;
  down) down ;;
  *) echo "usage: $0 up|chaos|down" >&2; exit 1 ;;
esac
