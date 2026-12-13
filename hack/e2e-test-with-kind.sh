#!/usr/bin/env bash
# Bash Strict Mode: https://github.com/guettli/bash-strict-mode
trap 'echo -e "\nWarning: a command failed. Exiting. Line ($0:$LINENO): $(sed -n "${LINENO}p" "$0" 2>/dev/null || true)\n" >&2; exit 3' ERR
set -Eeuo pipefail

usage() {
	cat >&2 <<'EOF'
Usage: ./hack/e2e-test-with-kind.sh run

Creates a temporary kind cluster with a random name, runs `go run . yaml e2e-readonly-sa`
against that cluster, and compares the generated YAML with the checked-in fixture at
`hack/e2e-test-with-kind/expected.yaml`.

Then it builds the container image with ko, installs the controller with
deploy/install.yaml, adds a CRD with a new API group, and checks that the controller
adds the group to the ClusterRole, and removes it after the CRD is gone. It checks that
--allow-service-proxy-get allows GET requests to one Service, and nothing else.

Needs go, kind, kubectl and ko (`mise install` provides them), and docker.
The kind cluster and temporary files are deleted automatically on exit.
EOF
}

if [[ $# -ne 1 || ${1:-} != "run" ]]; then
	usage
	exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
actual_file="$(mktemp)"
kubeconfig_file="$(mktemp)"
ro_kubeconfig="$(mktemp)"
readonly script_dir repo_root actual_file kubeconfig_file ro_kubeconfig
readonly expected_file="$script_dir/e2e-test-with-kind/expected.yaml"
readonly service_account_name="e2e-readonly-sa"
readonly role_name="read-all-except-secrets"
readonly controller_namespace="readonly-kubernetes-service-account"
readonly crd_group="e2e.example.com"
# expected.yaml depends on the Kubernetes version: update both together.
readonly kind_image="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
cluster_name=""

cleanup() {
	local exit_code=$?
	trap - EXIT INT TERM
	if [[ -n "$cluster_name" ]]; then
		if [[ $exit_code -ne 0 ]]; then
			echo "Logs of the controller:" >&2
			KUBECONFIG="$kubeconfig_file" kubectl -n "$controller_namespace" \
				logs deployment/controller --tail=100 >&2 || true
		fi
		kind delete cluster --name "$cluster_name" >/dev/null 2>&1 || true
	fi
	rm -f "$actual_file" "$kubeconfig_file" "$ro_kubeconfig"
	exit "$exit_code"
}

trap cleanup EXIT INT TERM

# wait_for runs the command once a second, until it succeeds. It gives up after 90 seconds.
wait_for() {
	local description="$1"
	shift
	local i
	for i in $(seq 90); do
		if "$@" >/dev/null 2>&1; then
			echo "ok: $description (after ${i}s)"
			return 0
		fi
		sleep 1
	done
	echo "timeout: $description" >&2
	return 1
}

role_groups() {
	kubectl get clusterrole "$role_name" -o jsonpath='{.rules[*].apiGroups}'
}

role_has_group() {
	local groups
	groups="$(role_groups)"
	grep -qF "\"$1\"" <<<"$groups"
}

# role_lacks_group fails when kubectl fails: an error must not look like success.
role_lacks_group() {
	local groups
	groups="$(role_groups)"
	! grep -qF "\"$1\"" <<<"$groups"
}

cluster_name="readonly-sa-e2e-$(LC_ALL=C od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

echo "Creating kind cluster $cluster_name using $kind_image"
kind create cluster \
	--name "$cluster_name" \
	--image "$kind_image" \
	--wait 120s \
	--kubeconfig "$kubeconfig_file"
export KUBECONFIG="$kubeconfig_file"

echo "Generating YAML with go run . yaml $service_account_name"
(
	cd "$repo_root"
	go run . yaml "$service_account_name" >"$actual_file"
)

echo "Comparing generated YAML with $expected_file"
diff -u "$expected_file" "$actual_file"

echo "Building the image with ko and loading it into kind"
image="$(
	cd "$repo_root"
	KO_DOCKER_REPO=kind.local KIND_CLUSTER_NAME="$cluster_name" ko build --sbom=none --base-import-paths .
)"
echo "Image: $image"

echo "Installing the controller"
sed "s#ghcr.io/guettli/readonly-kubernetes-service-account:latest#$image#" "$repo_root/deploy/install.yaml" |
	kubectl apply -f -
kubectl -n "$controller_namespace" rollout status deployment/controller --timeout=120s
wait_for "the controller filled the ClusterRole" role_has_group apps

# The SA and the binding for the checks below. The output of the yaml command contains the
# ClusterRole too, with the rules of now.
kubectl apply -f "$actual_file"

echo "Adding a CRD with the new API group $crd_group"
kubectl apply -f - <<EOF
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.$crd_group
spec:
  group: $crd_group
  names:
    kind: Widget
    plural: widgets
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
EOF
wait_for "the controller added $crd_group" role_has_group "$crd_group"

readonly sa_user="system:serviceaccount:default:$service_account_name"
wait_for "the service account can list widgets" \
	kubectl auth can-i list "widgets.$crd_group" --as="$sa_user"
if kubectl auth can-i list secrets --as="$sa_user" >/dev/null 2>&1; then
	echo "error: the service account can list secrets" >&2
	exit 1
fi

echo "Creating kubeconfigs for the service account"
for token_flag in "--duration=1h" "--long-lived"; do
	(
		cd "$repo_root"
		go run . kubeconfig "$token_flag" -o "$ro_kubeconfig" "$service_account_name"
	)
	if [[ "$(stat -c %a "$ro_kubeconfig")" != 600 ]]; then
		echo "error: the kubeconfig is not mode 0600" >&2
		exit 1
	fi
	whoami="$(KUBECONFIG="$ro_kubeconfig" kubectl auth whoami -o jsonpath='{.status.userInfo.username}')"
	if [[ $whoami != "$sa_user" ]]; then
		echo "error: the kubeconfig ($token_flag) authenticates as $whoami, not as $sa_user" >&2
		exit 1
	fi
	echo "ok: kubeconfig $token_flag authenticates as $whoami"
	if KUBECONFIG="$ro_kubeconfig" kubectl get secrets -A >/dev/null 2>&1; then
		echo "error: the kubeconfig ($token_flag) can read secrets" >&2
		exit 1
	fi
done

echo "--allow-service-proxy-get: GET to one Service via the proxy of the API server"
# The health endpoint of the controller is the Service: it needs no other image.
kubectl -n "$controller_namespace" apply -f - <<EOF
apiVersion: v1
kind: Service
metadata:
  name: health
spec:
  selector:
    app.kubernetes.io/name: readonly-kubernetes-service-account
  ports:
    - port: 8081
      targetPort: health
EOF
(
	cd "$repo_root"
	go run . kubeconfig --apply --duration=1h -o "$ro_kubeconfig" \
		--allow-service-proxy-get "$controller_namespace/health:8081" "$service_account_name"
)
readonly proxy_path="/api/v1/namespaces/$controller_namespace/services"
wait_for "the service account can GET /healthz of the Service" \
	env KUBECONFIG="$ro_kubeconfig" kubectl get --raw "$proxy_path/health:8081/proxy/healthz"
# RBAC compares the name in the URL as a string: without the port it is another name.
for denied in "get --raw $proxy_path/health/proxy/healthz" \
	"create --raw $proxy_path/health:8081/proxy/healthz -f /dev/null" \
	"get --raw /api/v1/namespaces/kube-system/services/kube-dns:53/proxy/"; do
	# shellcheck disable=SC2086 # the words are the arguments
	if output="$(KUBECONFIG="$ro_kubeconfig" kubectl $denied 2>&1)"; then
		echo "error: the service account may: kubectl $denied" >&2
		exit 1
	fi
	if ! grep -q Forbidden <<<"$output"; then
		echo "error: kubectl $denied failed, but not with Forbidden: $output" >&2
		exit 1
	fi
	echo "ok: forbidden: kubectl $denied"
done

echo "kubeconfig --apply without --allow-service-proxy-get takes the access away"
(
	cd "$repo_root"
	go run . kubeconfig --apply --duration=1h -o "$ro_kubeconfig" "$service_account_name"
)
if kubectl -n "$controller_namespace" get role "$service_account_name-service-proxy-get" >/dev/null 2>&1; then
	echo "error: the Role of --allow-service-proxy-get is still there" >&2
	exit 1
fi
if KUBECONFIG="$ro_kubeconfig" kubectl get --raw "$proxy_path/health:8081/proxy/healthz" >/dev/null 2>&1; then
	echo "error: the service account may still GET /healthz of the Service" >&2
	exit 1
fi
echo "ok: the access is gone"

echo "Applying the old YAML again: it lacks $crd_group, the controller must add it back"
kubectl apply -f "$actual_file"
wait_for "the controller restored $crd_group" role_has_group "$crd_group"

echo "Deleting the CRD"
kubectl delete crd "widgets.$crd_group"
wait_for "the controller removed $crd_group" role_lacks_group "$crd_group"

echo "kind e2e test passed"
