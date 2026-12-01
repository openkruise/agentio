#!/usr/bin/env bash
set -euo pipefail

# Uses the caller's explicit KUBECONFIG/context; changes only this benchmark namespace.
root="$(cd "$(dirname "$0")/../.." && pwd)"
results="${1:-$root/out/dns-bench}"
namespace=sandbox-dns-bench
mkdir -p "$results"
kubectl apply -f "$root/bench/dns/kind.yaml"
kubectl -n "$namespace" rollout status deployment/upstream --timeout=120s
kubectl -n "$namespace" rollout status deployment/dns-server --timeout=120s
node="$(kubectl -n "$namespace" get pod -l app=dns-server -o jsonpath='{.items[0].spec.nodeName}')"

run_case() {
  local name="$1"
  shift
  kubectl -n "$namespace" delete pod "load-$name" --ignore-not-found
  kubectl get --raw "/api/v1/nodes/$node/proxy/stats/summary" > "$results/$name.before.json"
  kubectl get --raw "/api/v1/namespaces/$namespace/services/upstream:8080/proxy/stats" > "$results/$name.upstream-before.json"
  kubectl -n "$namespace" run "load-$name" --restart=Never --image=agentio-dns-bench:dev \
    --image-pull-policy=Never \
    --override-type=strategic \
    --overrides="{\"spec\":{\"containers\":[{\"name\":\"load-$name\",\"resources\":{\"requests\":{\"cpu\":\"2\",\"memory\":\"512Mi\"},\"limits\":{\"cpu\":\"4\",\"memory\":\"2Gi\"}}}]}}" \
    --command -- /usr/local/bin/dns-load "$@"
  local phase=Pending
  for ((attempt = 0; attempt < 240; attempt++)); do
    phase="$(kubectl -n "$namespace" get pod "load-$name" -o jsonpath='{.status.phase}')"
    if [[ "$phase" == Succeeded || "$phase" == Failed ]]; then
      break
    fi
    sleep 1
  done
  if [[ "$phase" != Succeeded ]]; then
    kubectl -n "$namespace" logs "load-$name"
    kubectl -n "$namespace" describe pod "load-$name"
    return 1
  fi
  kubectl -n "$namespace" logs "load-$name" > "$results/$name.json"
  kubectl get --raw "/api/v1/nodes/$node/proxy/stats/summary" > "$results/$name.after.json"
  kubectl get --raw "/api/v1/namespaces/$namespace/services/upstream:8080/proxy/stats" > "$results/$name.upstream-after.json"
  python3 - "$results/$name.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))['result']
print(sys.argv[1], {k: r[k] for k in ('operations', 'ops_per_second', 'p50_ms', 'p99_ms', 'errors')}, flush=True)
PY
}

# First verify the actual cluster DNS path using the Pod's resolv.conf.
cluster_ip="$(kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')"
run_case cluster-dns -hostname=kubernetes.default.svc.cluster.local -expect-ip="$cluster_ip" \
  -sandboxes=1 -domains=1 -requests=10 -concurrency=1 -connections=1

upstream_ip="$(kubectl -n "$namespace" get service upstream -o jsonpath='{.spec.clusterIP}')"
kubectl -n "$namespace" patch deployment dns-server --type=json \
  -p="[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"-cache-capacity=100000\",\"-upstream=$upstream_ip:5353\"]}]"
kubectl -n "$namespace" rollout status deployment/dns-server --timeout=120s

run_case hot-single -sandboxes=1 -domains=1 -requests=1000000 -concurrency=64 -duration=120s
kubectl -n "$namespace" rollout restart deployment/dns-server
kubectl -n "$namespace" rollout status deployment/dns-server --timeout=120s
run_case hot-100k -sandboxes=10000 -domains=10 -requests=1000000 -concurrency=64 -duration=120s
kubectl -n "$namespace" rollout restart deployment/dns-server
kubectl -n "$namespace" rollout status deployment/dns-server --timeout=120s
run_case cold-100k -sandboxes=10000 -domains=10 -requests=100000 -concurrency=128 -warmup=false -duration=120s
run_case offered-20k -sandboxes=10000 -domains=10 -requests=400000 -concurrency=128 -rate=20000 -duration=120s

# Force every request through DNS to distinguish upstream cost from hot-cache RPC cost.
kubectl -n "$namespace" patch deployment upstream --type=json \
  -p='[{"op":"replace","path":"/spec/template/spec/containers/0/args","value":["-ttl=0"]}]'
kubectl -n "$namespace" rollout status deployment/upstream --timeout=120s
kubectl -n "$namespace" rollout restart deployment/dns-server
kubectl -n "$namespace" rollout status deployment/dns-server --timeout=120s
run_case uncached -sandboxes=1000 -domains=10 -requests=200000 -concurrency=64 -warmup=false -duration=120s
kubectl -n "$namespace" get pods -o wide > "$results/pods.txt"
kubectl version -o json > "$results/kubernetes.json"
printf 'Results saved to %s\n' "$results"
