#!/bin/sh
# Prints what an engineer needs when the chart job fails, without printing a secret: Secrets are
# listed by name only, and tokens, setup codes and passwords are taken out of every log line.
#
#   kind-diagnose.sh NAMESPACE
set -u
NS=${1:?namespace}
redact() {
	sed -E -e 's/dctl_[a-z]+_[A-Za-z0-9_-]+/dctl_REDACTED/g' \
		-e 's#(postgres(ql)?://)[^@[:space:]"]*@#\1REDACTED@#g' \
		-e "s/(PASSWORD )'[^']*'/\1'REDACTED'/g"
}
section() { printf '\n===== %s =====\n' "$*"; }

section "pods"
kubectl -n "$NS" get pods -o wide
section "events, oldest first"
kubectl -n "$NS" get events --sort-by=.lastTimestamp -o wide | redact
section "helm"
helm -n "$NS" status datactl | redact
helm -n "$NS" history datactl
section "workloads, claims, policies, and the names of secrets and config maps"
kubectl -n "$NS" get deploy,statefulset,cronjob,job,service,pvc,networkpolicy -o wide
kubectl -n "$NS" get secrets,configmaps -o name

for pod in $(kubectl -n "$NS" get pods -o name); do
	ready=$(kubectl -n "$NS" get "$pod" -o jsonpath='{.status.containerStatuses[*].ready}')
	case " $ready " in
	*" false "* | "  ")
		section "describe $pod (not ready)"
		kubectl -n "$NS" describe "$pod" | redact
		;;
	esac
	for c in $(kubectl -n "$NS" get "$pod" -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}'); do
		section "logs $pod $c"
		kubectl -n "$NS" logs "$pod" -c "$c" --tail=80 2>&1 | redact
		previous=$(kubectl -n "$NS" logs "$pod" -c "$c" --previous --tail=80 2>/dev/null) || previous=""
		if [ -n "$previous" ]; then
			section "logs $pod $c (before the last restart)"
			printf '%s\n' "$previous" | redact
		fi
	done
done
section "why a worker is not ready"
kubectl -n "$NS" exec deploy/datactl-worker -- /usr/local/bin/datactl healthcheck --url http://127.0.0.1:8471/readyz 2>&1 | redact
section "why a gateway is not ready"
kubectl -n "$NS" exec deploy/datactl-gateway -- /usr/local/bin/datactl healthcheck --url http://127.0.0.1:8480/readyz 2>&1 | redact
exit 0
