# readonly-kubernetes-service-account

Create a Kubernetes service account which can read everything, except secrets, and a
kubeconfig which uses it.

The tool has three commands:

* `yaml` prints the YAML for the ServiceAccount, the ClusterRole and the ClusterRoleBinding.
* `kubeconfig` creates a kubeconfig which uses the service account.
* `controller` runs in the cluster and keeps the ClusterRole up to date, for example after
  somebody added a CRD with a new API group.

## Install

Run it without installing (needs Go):

```bash
go run github.com/guettli/readonly-kubernetes-service-account@latest --help
```

Or download a binary for Linux, macOS or Windows from the
[releases](https://github.com/guettli/readonly-kubernetes-service-account/releases).
The container image for the controller is
`ghcr.io/guettli/readonly-kubernetes-service-account`.

## Usage

<!-- usage:start -->
```text
Usage: readonly-kubernetes-service-account <command> [flags] <sa-name>
Creates a Kubernetes service account which can read everything, except secrets.

Commands:
  yaml       print the YAML for the ServiceAccount, the ClusterRole and the binding
  kubeconfig create a kubeconfig which uses the service account
  controller keep the rules of the ClusterRole up to date, for example after
             somebody added a CRD. It runs until it gets stopped
  version    print the version

Run "readonly-kubernetes-service-account <command> --help" to see the flags of a command.

Run without installing:

go run github.com/guettli/readonly-kubernetes-service-account@latest yaml -o ro-sa.yaml ro-sa
```
<!-- usage:end -->

## The yaml command

```bash
go run github.com/guettli/readonly-kubernetes-service-account@latest \
    yaml -o ro-sa.yaml ro-sa
kubectl apply -f ro-sa.yaml
```

The command connects to your cluster to see which API groups and resources exist, but it
changes nothing there. Up to version v0.0.3 you called the tool without the `yaml` word.

The rules are a snapshot: they list the API groups and resources which exist now. Read on
to see why the `controller` command exists.

<!-- yaml-usage:start -->
```text
Usage: readonly-kubernetes-service-account yaml [flags] <sa-name>
Prints the YAML for a service account which can read all resources, except secrets:
a ServiceAccount, a ClusterRole and a ClusterRoleBinding.
The SA gets access to all core resources (except secrets), and to the resources of all
non-core API groups. Of the subresources, only status, scale and log are included:
exec, attach, portforward and proxy would give access to the inside of a pod, and that
includes the secrets the pod uses. For the same reason the console and vnc of KubeVirt
are left out. In every API group, resources which hold credentials are left out:
secrets, kubeconfigs, and all with "token" in the name (like Rancher's tokens).
This command connects to your cluster, discovers which API resources and API groups
exist, and uses that information to generate the ClusterRole.
With --allow-service-proxy-get the YAML contains a Role and a RoleBinding per namespace, which
let the service account send GET requests to these Services, for example to read the
alerts of an Alertmanager. Read the README before: GET is not always a read.
It changes nothing in the cluster. Apply the YAML with kubectl, or let the kubeconfig
command do that for you with --apply.
By default it prints the YAML to stdout. With -o it writes the YAML to a file.

Flags:
      --allow-partial                     continue when the discovery of
                                          an API group fails (for example
                                          an aggregated API is down): that
                                          group gets no rule
      --allow-service-proxy-get service   allow GET requests to this
                                          service
                                          (namespace/[scheme:]name[:port],
                                          for example
                                          monitoring/alertmanager:9093)
                                          via the proxy of the API server.
                                          Repeat it for more. Only for
                                          Services which change nothing on
                                          GET: see the README
      --binding-name string               name of the generated
                                          ClusterRoleBinding (default:
                                          <sa-name>-<role-name>)
  -h, --help                              help for yaml
      --namespace string                  namespace for the ServiceAccount
                                          subject (default "default")
  -o, --output string                     write YAML to file instead of stdout
      --role-name string                  name of the generated
                                          ClusterRole (default
                                          "read-all-except-secrets")

Example:

  readonly-kubernetes-service-account yaml -o ro-sa.yaml ro-sa
```
<!-- yaml-usage:end -->

## The kubeconfig command

Most people do not want the YAML, they want a kubeconfig which uses the service account.
This command creates one. It reads your current kubeconfig to find the cluster, so use it
while you are still connected as a user who may create tokens.

Create the service account, the ClusterRole and the binding, and write a kubeconfig with
a token which never expires:

```bash
go run github.com/guettli/readonly-kubernetes-service-account@latest \
    kubeconfig --apply --long-lived -o ro-sa.kubeconfig ro-sa
```

If you applied the YAML yourself, leave out `--apply`. If a token for one day is enough,
use `--duration 24h` instead of `--long-lived`:

```bash
go run github.com/guettli/readonly-kubernetes-service-account@latest \
    kubeconfig --duration 24h -o ro-sa.kubeconfig ro-sa
```

Then use it:

```bash
export KUBECONFIG=ro-sa.kubeconfig
kubectl get pods -A       # works
kubectl get secrets -A    # forbidden
```

<!-- kubeconfig-usage:start -->
```text
Usage: readonly-kubernetes-service-account kubeconfig [flags] <sa-name>
Creates a kubeconfig which uses the service account, and prints it to stdout.
The service account must exist in the cluster, unless you use --apply.
You have to say how long the token is valid: --duration or --long-lived.

Flags:
      --allow-partial                     with --apply: continue when the
                                          discovery of an API group fails
                                          (for example an aggregated API
                                          is down): that group gets no rule
      --allow-service-proxy-get service   with --apply: allow GET requests
                                          to this service
                                          (namespace/[scheme:]name[:port],
                                          for example
                                          monitoring/alertmanager:9093)
                                          via the proxy of the API server.
                                          Repeat it for more. Only for
                                          Services which change nothing on
                                          GET: see the README
      --apply                             create the ServiceAccount, the
                                          ClusterRole and the
                                          ClusterRoleBinding in the
                                          cluster first, and the Roles of
                                          --allow-service-proxy-get
                                          (deleting those of namespaces no
                                          longer named)
      --binding-name string               name of the ClusterRoleBinding,
                                          only used with --apply (default:
                                          <sa-name>-<role-name>)
      --duration duration                 how long the token is valid, for
                                          example 24h. The API server may
                                          grant less
  -h, --help                              help for kubeconfig
      --long-lived                        use a token which never expires.
                                          It is stored in a secret named
                                          <sa-name>-token
      --namespace string                  namespace of the ServiceAccount
                                          (default "default")
  -o, --output string                     write kubeconfig to file (mode
                                          0600) instead of stdout
      --role-name string                  name of the ClusterRole, only
                                          used with --apply (default
                                          "read-all-except-secrets")

Examples:

  # The service account already exists, and a token for one day is enough:
  readonly-kubernetes-service-account kubeconfig --duration 24h -o ro-sa.kubeconfig ro-sa

  # Create everything, with a token which never expires (for CI or monitoring):
  readonly-kubernetes-service-account kubeconfig --apply --long-lived -o ro-sa.kubeconfig ro-sa
```
<!-- kubeconfig-usage:end -->

## Reading the API of a Service: --allow-service-proxy-get

Some things you want to read are not Kubernetes objects: the alerts of an Alertmanager, the
rules of vmalert or Prometheus. They are behind the proxy of the API server
(`services/proxy`), which the ClusterRole leaves out: in general a proxy request can do
anything the Service does.

With `--allow-service-proxy-get` the `yaml` command (and `kubeconfig --apply`) adds a Role
and a RoleBinding named `<sa-name>-service-proxy-get` to the namespace of each Service.
They let the service account send GET requests to exactly these Services:

```bash
go run github.com/guettli/readonly-kubernetes-service-account@latest yaml \
    --allow-service-proxy-get monitoring/alertmanager:9093 \
    --allow-service-proxy-get monitoring/vmalert:8880 \
    -o ro-sa.yaml ro-sa

kubectl get --raw /api/v1/namespaces/monitoring/services/alertmanager:9093/proxy/api/v2/alerts
```

* Only the verb `get`. The API server maps the HTTP method to the verb: POST, PUT, PATCH
  and DELETE are forbidden. But HEAD is a `get` too, and so is a request to upgrade the
  connection (WebSocket, HTTP/2 over cleartext): after the upgrade, the API server only
  passes bytes, and RBAC sees nothing of them. A GET request may also carry a body.
* The name is compared as a string, as it is in the URL: `alertmanager:9093` does not
  allow `alertmanager` (the first port of the Service) or `http:alertmanager:9093`. Give
  the form your clients use.
* A Role, not a rule of the ClusterRole: there, `alertmanager:9093` would allow every
  Service of that name, in every namespace.
* The grant follows the name of the Service, not the pods behind it: who may change the
  Service or its EndpointSlices decides where the requests go. The requests come from the
  API server, so NetworkPolicies of the pods do not stop them.
* Kubernetes lets you create the Role only if you may send these GET requests yourself.
* `kubeconfig --apply` deletes the Roles and RoleBindings `<sa-name>-service-proxy-get`
  (created by this tool) of namespaces which you no longer name. With the `yaml` command,
  delete them yourself: `kubectl -n <namespace> delete role,rolebinding <sa-name>-service-proxy-get`.

GET is not always a read. HTTP says GET should change nothing, but the Service decides.
Allow only Services whose GET requests change nothing:

| Service | GET only reads? |
|---|---|
| Alertmanager | yes. Silences are created with POST, `/-/reload` needs POST |
| Prometheus | yes. The admin API and `/-/reload` need POST or PUT. A GET can run an expensive query |
| vmalert | yes, except `/-/reload`, which only reloads the rules |
| VictoriaMetrics (single node) | no: `/api/v1/admin/tsdb/delete_series`, `/snapshot/create`, `/snapshot/delete_all` and `/internal/force_merge` work with GET |
| a Service of your own | only if no GET request changes something, and it has no WebSocket endpoint |

An auth key (like `-deleteAuthKey` of VictoriaMetrics) protects such an endpoint only if
it comes from a Secret: the service account can read the args and the env values of every
pod.

The controller does not touch these Roles: they do not depend on the API resources of the
cluster. Put them into git, or apply them with `kubeconfig --apply`.

## The controller command

The `yaml` and `kubeconfig` commands write the rules of the ClusterRole once. The rules
list the API groups and resources of the cluster. When somebody installs a CRD later, for
example with a Helm chart, the service account cannot read it.

The `controller` command fixes that. It watches CustomResourceDefinitions and
APIServices. After each change it asks the API server again which resources exist, and
updates the rules of the ClusterRole. It also checks every ten minutes (`--resync`), for
example to see new core resources after an upgrade of Kubernetes. When somebody changes
the rules by hand, it changes them back.

Install it in the cluster:

```bash
kubectl apply -f https://github.com/guettli/readonly-kubernetes-service-account/releases/latest/download/install.yaml
```

This creates the namespace `readonly-kubernetes-service-account` with the controller, and
the ClusterRole `read-all-except-secrets` without rules. The controller fills in the rules.
See [deploy/install.yaml](deploy/install.yaml). Then create the service accounts as before,
with the `kubeconfig` or the `yaml` command.

How it works together with other tools:

* The controller owns only the `rules` and the `created-by` annotation of the ClusterRole
  (server-side apply with the field manager `readonly-kubernetes-service-account`).
  `kubeconfig --apply` uses the same field manager, so the two do not fight.
* GitOps tools like Flux or Argo CD can apply `install.yaml`: it contains the ClusterRole
  without rules, so they do not fight with the controller. Do not put the output of the
  `yaml` command into git together with the controller. Its rules are a snapshot: each
  time the GitOps tool applies them, the controller has to fix them again, and for a
  moment the service account cannot read new resources.
* The controller does not create the ClusterRole. It may change only this one
  ClusterRole, so it has no permission to create ClusterRoles.
* Kubernetes lets nobody grant permissions which they do not have themselves. The
  controller cannot read everything, so it needs the `escalate` verb, but only for this
  one ClusterRole. Whoever controls the controller's service account can put any rule into
  that ClusterRole. Protect the namespace like any other admin tool.
* With `--role-name` it manages a different ClusterRole. Change the name in
  `install.yaml` too.

The controller logs every change of the rules: which group and resource it added or
removed.

You can run it outside the cluster, too, with your own kubeconfig. That is handy for a
test, but it stops when you close the terminal.

<!-- controller-usage:start -->
```text
Usage: readonly-kubernetes-service-account controller [flags]
Keeps the rules of the ClusterRole up to date. It runs until it gets stopped.
The yaml and kubeconfig commands write the rules once. When somebody adds a CRD with a
new API group later, the service account cannot read it. This command watches CRDs and
APIServices, discovers the API resources again after each change, and updates the rules
of the ClusterRole. It also checks every --resync interval, and undoes manual changes
of the rules.
It changes only the rules (server-side apply), and only of this one ClusterRole, which
must exist. It does not create service accounts or bindings.
Usually it runs in the cluster: see deploy/install.yaml in the repository. It works
outside the cluster too, with your kubeconfig.

Flags:
      --health-addr string   serve /healthz and /readyz on this address,
                             for example :8081. Empty: off
  -h, --help                 help for controller
      --resync duration      check this often, even without a watch event
                             (default 10m0s)
      --role-name string     name of the ClusterRole to keep up to date
                             (default "read-all-except-secrets")

Example:

  readonly-kubernetes-service-account controller --role-name read-all-except-secrets
```
<!-- controller-usage:end -->

## Which kind of token?

There is no default. You have to say what you want:

`--duration 8h` asks the API server for a token which expires. Nothing is stored in the
cluster. Some clusters limit how long such a token may live, so you may get less time than
you asked for. The tool prints the expiration date, and says so when you got less. When
the token expires, run the command again.

`--long-lived` creates a secret named `<sa-name>-token`. Kubernetes puts a token into that
secret, and the token works until you delete the secret. Use this for things which have to
keep working without a human around: CI, monitoring, a dashboard, a script on a server.

## Revoking access

A long-lived token stops working when you delete its secret:

```bash
kubectl -n default delete secret ro-sa-token
```

Tokens from `--duration` cannot be revoked one by one. Deleting the service account
invalidates all of its tokens:

```bash
kubectl -n default delete serviceaccount ro-sa
```

In both cases the token keeps working for a few more seconds, because the API server
caches the result of the last check.

## What the service account can do, and what it cannot

It can read every resource of the cluster, except secrets.

It cannot use exec, attach, port-forward or the proxy subresources. Those look like reads,
but they are not: with `get pods/exec` you can run commands in any pod, and from inside a
pod you can read its environment variables, its mounted secrets and its service account
token. A "readonly" account which can do that can read your secrets, so this tool leaves
those permissions out.

The same is true for some APIs which are not part of Kubernetes. For example KubeVirt
opens the console and the VNC screen of a virtual machine with `get`. So the ClusterRole
does not say "all resources" (`*`) for an API group. It lists the resources of each group.
Of the subresources it contains only `status`, `scale` and `log`: a list of the dangerous
ones would miss the next one, which a new API adds. Resources named `secrets` or
`kubeconfigs`, or with `token` in the name, are left out in every group: some APIs keep
credentials in their own resources. For example Rancher stores the tokens of its users in
`tokens.management.cattle.io`, in plain text unless token hashing is on. Fleet's
`contents`, `bundles` and `bundledeployments` are left out, because they hold copies of
the manifests Fleet deploys, Secrets included. A resource which supports none of `get`,
`list` and `watch` is left out, too. The rules only contain the verbs `get`, `list` and
`watch`, never `*`. Names from the discovery which are not valid resource or group names
are ignored, so a broken aggregated API cannot add a wildcard.

These filters go by name. They cannot see a password which somebody wrote into a
resource that is fine to read, for example as a literal environment variable of a pod
or a CronJob. Check what your cluster stores where.

When an aggregated API (for example metrics-server) does not answer, the `yaml` and
`kubeconfig --apply` commands fail, because the ClusterRole would lack its group. Use
`--allow-partial` to go on without that group. The controller keeps the rule it had for
that group, and removes from it what it would not grant itself.

The `kubeconfig` command checks with the API server that the token belongs to the service
account, before it writes the kubeconfig.

If you want to check the permissions yourself, use the `--subresource` form. The short
form is misleading: `kubectl auth can-i get pods/exec` answers yes, although exec is
denied.

```bash
export KUBECONFIG=ro-sa.kubeconfig
kubectl auth can-i get pods --subresource=exec   # no
kubectl auth can-i get pods --subresource=log    # yes
kubectl exec some-pod -- env                     # forbidden
```

Keep in mind what "read everything except secrets" still includes: config maps, pod logs,
and passwords which somebody wrote directly into a pod spec as an environment variable,
or into a custom resource (for example the cloud-init user data of a KubeVirt VM, or the
values of a Flux HelmRelease). Treat the kubeconfig like a password. A secret which a pod
uses via `secretKeyRef` is not readable, because the pod spec only contains the name of
the secret, not its value.

## Development

The tools (Go, golangci-lint, prek, kind, ko, ...) are pinned in [mise.toml](mise.toml) and
[mise.lock](mise.lock). Install them with `mise install`. After changing a version in
`mise.toml`, run `mise lock`.

[prek](https://prek.j178.dev) runs the checks of [prek.toml](prek.toml): golangci-lint
(config in [.golangci.yml](.golangci.yml)), `go test`, `go mod tidy`, shellcheck, shfmt,
actionlint, betterleaks, and it checks that the usage texts in this README are up to date.
Install the git hook with `prek install`, or run all checks with:

```bash
prek run --all-files
```

[hack/update-readme.sh](hack/update-readme.sh) copies the usage texts of the program into
this README.

The end-to-end test creates a kind cluster, checks the output of the `yaml` command, builds
the image with ko, installs the controller, adds a CRD and checks that the ClusterRole
follows. It needs Docker:

```bash
./hack/e2e-test-with-kind.sh run
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs all of this.

### Releases

Every merge to `main` which passed CI and changes the program is released
([.github/workflows/release.yml](.github/workflows/release.yml)): it gets the next patch
version. [GoReleaser](https://goreleaser.com) builds the binaries and the container
image, and the release gets an `install.yaml` with the image of that release, pinned by
digest. Changes to docs, tests, CI or repo tooling are not released. For a minor or major
version, push a `v*` tag yourself, after CI passed for that commit.

[Renovate](https://docs.renovatebot.com) ([renovate.json5](renovate.json5)) opens weekly
pull requests for the tools, Go modules, GitHub Actions and the base image.

## Feedback?

Please create an issue if you have an idea for how we could improve this tool.
