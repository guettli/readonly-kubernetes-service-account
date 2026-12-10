package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

func TestParseArgsDefaults(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"yaml", "example-sa"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if parsed.yaml == nil {
		t.Fatal("parseArgs() did not parse the YAML command")
	}
	opts := *parsed.yaml

	if opts.saName != "example-sa" {
		t.Fatalf("opts.saName = %q, want %q", opts.saName, "example-sa")
	}
	if opts.namespace != saNamespace {
		t.Fatalf("opts.namespace = %q, want %q", opts.namespace, saNamespace)
	}
	if opts.roleName != "read-all-except-secrets" {
		t.Fatalf("opts.roleName = %q, want %q", opts.roleName, "read-all-except-secrets")
	}
	if opts.bindingName != "example-sa-read-all-except-secrets" {
		t.Fatalf("opts.bindingName = %q, want %q", opts.bindingName, "example-sa-read-all-except-secrets")
	}
	if opts.argsComment != "" {
		t.Fatalf("opts.argsComment = %q, want empty string", opts.argsComment)
	}
}

func TestParseArgsCustomFlags(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{
		"yaml",
		"--namespace", "mgt-system",
		"--role-name", "autopilot:autopilot-readers",
		"--binding-name", "autopilot-reader",
		"autopilot-reader",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if parsed.yaml == nil {
		t.Fatal("parseArgs() did not parse the YAML command")
	}
	opts := *parsed.yaml

	if opts.namespace != "mgt-system" {
		t.Fatalf("opts.namespace = %q, want %q", opts.namespace, "mgt-system")
	}
	if opts.roleName != "autopilot:autopilot-readers" {
		t.Fatalf("opts.roleName = %q, want %q", opts.roleName, "autopilot:autopilot-readers")
	}
	if opts.bindingName != "autopilot-reader" {
		t.Fatalf("opts.bindingName = %q, want %q", opts.bindingName, "autopilot-reader")
	}
	if opts.argsComment != "# Args: --namespace mgt-system --role-name autopilot:autopilot-readers --binding-name autopilot-reader\n" {
		t.Fatalf("opts.argsComment = %q, want exact raw args comment", opts.argsComment)
	}
}

func TestRenderResourcesIncludesHeaderArgsCommentAndAnnotations(t *testing.T) {
	t.Parallel()

	opts := options{
		saName:      "autopilot-reader",
		namespace:   "mgt-system",
		roleName:    "autopilot:autopilot-readers",
		bindingName: "autopilot-reader",
		argsComment: "# Args: --namespace mgt-system --role-name autopilot:autopilot-readers --binding-name autopilot-reader\n",
	}
	rules := []rbacv1.PolicyRule{
		{
			APIGroups: []string{""},
			Resources: []string{"pods"},
			Verbs:     []string{"get", "list", "watch"},
		},
	}

	data, err := renderResources(buildResources(opts, rules), opts.argsComment)
	if err != nil {
		t.Fatalf("renderResources() error = %v", err)
	}

	got := string(data)
	if !strings.HasPrefix(got, "# Created by https://github.com/guettli/readonly-kubernetes-service-account\n"+opts.argsComment) {
		t.Fatalf("rendered YAML missing expected header:\n%s", got)
	}
	if !strings.Contains(got, "annotations:") {
		t.Fatalf("rendered YAML missing annotations:\n%s", got)
	}
	if !strings.Contains(got, "created-by: create-readonly-service-account") {
		t.Fatalf("rendered YAML missing created-by annotation:\n%s", got)
	}
	if !strings.Contains(got, "namespace: mgt-system") {
		t.Fatalf("rendered YAML missing namespace override:\n%s", got)
	}
	if !strings.Contains(got, "name: autopilot:autopilot-readers") {
		t.Fatalf("rendered YAML missing custom role name:\n%s", got)
	}
	if !strings.Contains(got, "name: autopilot-reader") {
		t.Fatalf("rendered YAML missing custom names:\n%s", got)
	}
}

func TestRenderResourcesOmitsArgsLineWhenEmpty(t *testing.T) {
	t.Parallel()

	data, err := renderResources(clusterResources{}, "")
	if err != nil {
		t.Fatalf("renderResources() error = %v", err)
	}

	got := string(data)
	want := "# Created by https://github.com/guettli/readonly-kubernetes-service-account\n"
	if got != want {
		t.Fatalf("renderResources() = %q, want %q", got, want)
	}
}

func TestFormatArgsCommentQuotesFlagValues(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{
		"yaml",
		"--output", "reader team.yaml",
		"--binding-name", "name'withquote",
		"example-sa",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if parsed.yaml == nil {
		t.Fatal("parseArgs() did not parse the YAML command")
	}

	want := "# Args: --output 'reader team.yaml' --binding-name 'name'\"'\"'withquote'\n"
	if parsed.yaml.argsComment != want {
		t.Fatalf("argsComment = %q, want %q", parsed.yaml.argsComment, want)
	}
}

func TestParseArgsNeedsACommand(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"no arguments at all":            {},
		"only the help flag":             {"--help"},
		"the old form without a command": {"example-sa"},
		"an unknown command":             {"kubecfg", "example-sa"},
	} {
		if _, err := parseArgs(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("parseArgs(%s) error = %v, want errUsage", name, err)
		}
	}
}

func TestIsReadableResourceCore(t *testing.T) {
	t.Parallel()

	excluded := []string{
		"secrets",
		"secrets/status",
		"pods/exec",
		"pods/attach",
		"pods/portforward",
		"pods/proxy",
		"services/proxy",
		"nodes/proxy",
		"bindings",
		"pods/binding",
		"pods/eviction",
		"namespaces/finalize",
		"serviceaccounts/token",
	}
	for _, name := range excluded {
		resource := metav1.APIResource{Name: name, Verbs: []string{"get", "create"}}
		if name == "bindings" || name == "pods/binding" || name == "pods/eviction" || name == "serviceaccounts/token" {
			resource.Verbs = []string{"create"}
		}
		if isReadableResource(&resource) {
			t.Errorf("isReadableResource(%q) = true, want false", name)
		}
	}

	kept := []string{
		"pods",
		"pods/log",
		"pods/status",
		"configmaps",
		"nodes",
		"nodes/status",
		"namespaces",
		"services",
		"serviceaccounts",
		"replicationcontrollers/scale",
	}
	for _, name := range kept {
		if !isReadableResource(&metav1.APIResource{Name: name, Verbs: []string{"get"}}) {
			t.Errorf("isReadableResource(%q) = false, want true", name)
		}
	}
}

func TestParseArgsKubeconfig(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"kubeconfig", "--duration", "8h", "--namespace", "mgt-system", "example-sa"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if parsed.kubeconfig == nil {
		t.Fatal("parseArgs() did not parse the kubeconfig command")
	}

	opts := *parsed.kubeconfig
	if opts.saName != "example-sa" {
		t.Fatalf("opts.saName = %q, want %q", opts.saName, "example-sa")
	}
	if opts.namespace != "mgt-system" {
		t.Fatalf("opts.namespace = %q, want %q", opts.namespace, "mgt-system")
	}
	if opts.duration != 8*time.Hour {
		t.Fatalf("opts.duration = %v, want %v", opts.duration, 8*time.Hour)
	}
	if opts.longLived {
		t.Fatal("opts.longLived = true, want false")
	}
	if opts.bindingName != "example-sa-read-all-except-secrets" {
		t.Fatalf("opts.bindingName = %q, want the default", opts.bindingName)
	}
}

func TestParseArgsKubeconfigNeedsExactlyOneTokenKind(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"neither flag":    {"kubeconfig", "example-sa"},
		"both flags":      {"kubeconfig", "--duration", "8h", "--long-lived", "example-sa"},
		"zero duration":   {"kubeconfig", "--duration", "0", "example-sa"},
		"missing sa name": {"kubeconfig", "--long-lived"},
	} {
		if _, err := parseArgs(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("parseArgs(%s) error = %v, want errUsage", name, err)
		}
	}
}

func TestBuildKubeconfig(t *testing.T) {
	t.Parallel()

	opts := kubeconfigOptions{saName: "ro-sa", namespace: "mgt-system"}
	restConfig := &rest.Config{Host: "https://api.example.com:6443"}

	config := buildKubeconfig(opts, "prod", restConfig, []byte("ca-data"), "token-data")

	if config.CurrentContext != "ro-sa@prod" {
		t.Fatalf("config.CurrentContext = %q, want %q", config.CurrentContext, "ro-sa@prod")
	}
	cluster, ok := config.Clusters["prod"]
	if !ok {
		t.Fatal("config has no cluster named prod")
	}
	if cluster.Server != "https://api.example.com:6443" {
		t.Fatalf("cluster.Server = %q, want the server of the current kubeconfig", cluster.Server)
	}
	if string(cluster.CertificateAuthorityData) != "ca-data" {
		t.Fatalf("cluster.CertificateAuthorityData = %q, want %q", cluster.CertificateAuthorityData, "ca-data")
	}
	if cluster.InsecureSkipTLSVerify {
		t.Fatal("cluster.InsecureSkipTLSVerify = true, want false")
	}
	if got := config.AuthInfos["ro-sa"].Token; got != "token-data" {
		t.Fatalf("token = %q, want %q", got, "token-data")
	}
	if got := config.Contexts["ro-sa@prod"].Namespace; got != "mgt-system" {
		t.Fatalf("context namespace = %q, want %q", got, "mgt-system")
	}
}

func TestRenderKubeconfigStartsWithComment(t *testing.T) {
	t.Parallel()

	config := buildKubeconfig(kubeconfigOptions{saName: "ro-sa", namespace: "default"},
		"prod", &rest.Config{Host: "https://api.example.com:6443"}, []byte("ca-data"), "token-data")

	data, err := renderKubeconfig(config)
	if err != nil {
		t.Fatalf("renderKubeconfig() error = %v", err)
	}
	if !strings.HasPrefix(string(data), "# Created by https://github.com/guettli/readonly-kubernetes-service-account\n") {
		t.Fatalf("kubeconfig does not start with the created-by comment:\n%s", data)
	}
}

func TestBuildKubeconfigInsecureCluster(t *testing.T) {
	t.Parallel()

	restConfig := &rest.Config{Host: "https://api.example.com:6443"}
	restConfig.Insecure = true

	config := buildKubeconfig(kubeconfigOptions{saName: "ro-sa", namespace: "default"},
		"prod", restConfig, []byte("ca-data"), "token-data")

	cluster := config.Clusters["prod"]
	if !cluster.InsecureSkipTLSVerify {
		t.Fatal("cluster.InsecureSkipTLSVerify = false, want true")
	}
	// kubectl refuses a kubeconfig which has both.
	if len(cluster.CertificateAuthorityData) != 0 {
		t.Fatalf("cluster.CertificateAuthorityData = %q, want empty", cluster.CertificateAuthorityData)
	}
}

func TestParseArgsVersion(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"version"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if !parsed.version {
		t.Fatal("parseArgs() did not parse the version command")
	}
}

func TestCheckFailedGroups(t *testing.T) {
	t.Parallel()

	if err := checkFailedGroups(nil, false); err != nil {
		t.Fatalf("checkFailedGroups(nil) error = %v", err)
	}
	if err := checkFailedGroups([]string{"metrics.k8s.io"}, true); err != nil {
		t.Fatalf("checkFailedGroups(allowPartial) error = %v", err)
	}
	err := checkFailedGroups([]string{"metrics.k8s.io"}, false)
	if err == nil || !strings.Contains(err.Error(), "metrics.k8s.io") || !strings.Contains(err.Error(), "--allow-partial") {
		t.Fatalf("checkFailedGroups() error = %v, want an error which names the group and --allow-partial", err)
	}
}

func TestParseArgsAllowPartial(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"yaml", "--allow-partial", "ro-sa"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs(yaml) error = %v", err)
	}
	if parsed.yaml == nil || !parsed.yaml.allowPartial {
		t.Fatal("parseArgs(yaml --allow-partial) did not set allowPartial")
	}

	parsed, err = parseArgs([]string{"kubeconfig", "--apply", "--allow-partial", "--duration", "1h", "ro-sa"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs(kubeconfig) error = %v", err)
	}
	if parsed.kubeconfig == nil || !parsed.kubeconfig.allowPartial {
		t.Fatal("parseArgs(kubeconfig --allow-partial) did not set allowPartial")
	}
}

func TestResolveVersion(t *testing.T) {
	t.Parallel()

	module := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}
	}
	for _, tc := range []struct {
		release string
		info    *debug.BuildInfo
		want    string
	}{
		{"v1.2.3", module("v0.0.1"), "v1.2.3"},
		{"dev", module("v0.1.0"), "v0.1.0"},
		{"dev", module("(devel)"), "dev"},
		{"dev", nil, "dev"},
	} {
		if got := resolveVersion(tc.release, tc.info); got != tc.want {
			t.Errorf("resolveVersion(%q, %v) = %q, want %q", tc.release, tc.info, got, tc.want)
		}
	}
}

func TestIsGrantableResource(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"pods":                                   true,
		"pods/log":                               true,
		"deployments/scale":                      true,
		"widgets.v2":                             true,
		"secrets":                                false,
		"secrets/status":                         false,
		"tokens":                                 false,
		"tokens/status":                          false,
		"samltokens":                             false,
		"clusterregistrationtokens":              false,
		"kubeconfigs":                            false,
		"*":                                      false,
		"pods/*":                                 false,
		"":                                       false,
		"Pods":                                   false,
		"pods/ephemeralcontainers":               false,
		"virtualmachineinstances/vnc":            false,
		"virtualmachineinstances/vnc/screenshot": false,
		"virtualmachineinstances/status/x":       false,
	} {
		if got := isGrantableResource(name); got != want {
			t.Errorf("isGrantableResource(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestIsGrantableGroupResource(t *testing.T) {
	t.Parallel()

	if isGrantableGroupResource("fleet.cattle.io", "contents") || isGrantableGroupResource("fleet.cattle.io", "bundles/status") {
		t.Error("fleet contents and bundles must not be grantable")
	}
	if !isGrantableGroupResource("fleet.cattle.io", "gitrepos") || !isGrantableGroupResource("example.com", "contents") {
		t.Error("gitrepos, and contents of another group, must be grantable")
	}
}

func TestIsValidGroup(t *testing.T) {
	t.Parallel()

	for group, want := range map[string]bool{
		"apps":        true,
		"kubevirt.io": true,
		"":            false,
		"*":           false,
		"Example.com": false,
		"bad group":   false,
	} {
		if got := isValidGroup(group); got != want {
			t.Errorf("isValidGroup(%q) = %v, want %v", group, got, want)
		}
	}
}

func TestWritePrivateFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "ro.kubeconfig")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { //nolint:gosec // the test needs a readable file
		t.Fatal(err)
	}
	if err := writePrivateFile(path, []byte("new")); err != nil {
		t.Fatalf("writePrivateFile() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("mode = %v, want 0600", mode)
	}
	data, err := os.ReadFile(path) //nolint:gosec // path is in t.TempDir()
	if err != nil || string(data) != "new" {
		t.Fatalf("content = %q, %v, want %q", data, err, "new")
	}

	// A symlink at the path is replaced, not followed.
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(link, []byte("token")); err != nil {
		t.Fatalf("writePrivateFile(link) error = %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("the symlink target was written: %v", err)
	}
}
