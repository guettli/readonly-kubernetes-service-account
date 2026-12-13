package main

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestParseServiceProxyGet(t *testing.T) {
	t.Parallel()

	got, err := parseServiceProxyGet([]string{
		"monitoring/vmalert:8880", "monitoring/alertmanager:9093", "monitoring/alertmanager:9093",
		"vault/https:vault:8200", "web/frontend", "web/frontend:http",
	})
	if err != nil {
		t.Fatalf("parseServiceProxyGet() error = %v", err)
	}
	want := map[string][]string{
		"monitoring": {"alertmanager:9093", "vmalert:8880"},
		"vault":      {"https:vault:8200"},
		"web":        {"frontend", "frontend:http"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for ns, names := range want {
		if !slices.Equal(got[ns], names) {
			t.Errorf("%s: got %v, want %v", ns, got[ns], names)
		}
	}

	for _, bad := range []string{
		"alertmanager:9093", "/alertmanager", "monitoring/", "Monitoring/alertmanager",
		"monitoring/alertmanager/x", "monitoring/ftp:alertmanager:21", "monitoring/alertmanager:",
		"monitoring/*", "monitoring/1am",
	} {
		if _, err := parseServiceProxyGet([]string{bad}); err == nil {
			t.Errorf("parseServiceProxyGet(%q): no error", bad)
		}
	}
}

func TestYAMLWithServiceProxyGet(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{
		"yaml", "--namespace", "ro",
		"--" + serviceProxyGetFlag, "monitoring/alertmanager:9093",
		"--" + serviceProxyGetFlag, "monitoring/vmalert:8880",
		"--" + serviceProxyGetFlag, "logs/loki:3100",
		"ro-sa",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	opts := *parsed.yaml
	wantComment := "# Args: --namespace ro --allow-service-proxy-get monitoring/alertmanager:9093 " +
		"--allow-service-proxy-get monitoring/vmalert:8880 --allow-service-proxy-get logs/loki:3100\n"
	if opts.argsComment != wantComment {
		t.Errorf("argsComment = %q, want %q", opts.argsComment, wantComment)
	}

	resources := buildResources(opts, nil)
	if len(resources.roles) != 2 || len(resources.roleBindings) != 2 {
		t.Fatalf("got %d roles, %d bindings, want 2 each", len(resources.roles), len(resources.roleBindings))
	}
	role, binding := resources.roles[1], resources.roleBindings[1]
	if role.Namespace != "monitoring" || role.Name != "ro-sa-service-proxy-get" {
		t.Errorf("role %s/%s", role.Namespace, role.Name)
	}
	rule := role.Rules[0]
	if !slices.Equal(rule.Resources, []string{"services/proxy"}) || !slices.Equal(rule.Verbs, []string{"get"}) ||
		!slices.Equal(rule.ResourceNames, []string{"alertmanager:9093", "vmalert:8880"}) {
		t.Errorf("rule %+v", rule)
	}
	if binding.RoleRef.Kind != "Role" || binding.RoleRef.Name != role.Name ||
		binding.Subjects[0].Name != "ro-sa" || binding.Subjects[0].Namespace != "ro" {
		t.Errorf("binding %+v", binding)
	}

	data, err := renderResources(resources, opts.argsComment)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n---\n"); got != 6 {
		t.Errorf("want 7 documents, got %d separators:\n%s", got, data)
	}
}

func TestServiceProxyGetDefaultIsNothing(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"yaml", "ro-sa"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if r := buildResources(*parsed.yaml, nil); len(r.roles) != 0 || len(r.roleBindings) != 0 {
		t.Errorf("roles without the flag: %v", r.roles)
	}
}

func TestKubeconfigServiceProxyGetNeedsApply(t *testing.T) {
	t.Parallel()

	args := []string{"kubeconfig", "--duration", "1h", "--" + serviceProxyGetFlag, "monitoring/alertmanager:9093", "ro-sa"}
	if _, err := parseArgs(args, io.Discard); !errors.Is(err, errUsage) {
		t.Errorf("without --apply: error = %v, want errUsage", err)
	}
	parsed, err := parseArgs(append([]string{"kubeconfig", "--apply"}, args[1:]...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.kubeconfig.serviceProxyGet["monitoring"]; !slices.Equal(got, []string{"alertmanager:9093"}) {
		t.Errorf("got %v", got)
	}
}

func TestServiceProxyRoleApplyConfig(t *testing.T) {
	t.Parallel()

	roles, bindings := serviceProxyRoles(options{
		saName: "ro-sa", namespace: "ro",
		serviceProxyGet: map[string][]string{"monitoring": {"alertmanager:9093"}},
	})
	rc := roleApplyConfig(roles[0])
	if *rc.Name != "ro-sa-service-proxy-get" || *rc.Namespace != "monitoring" ||
		!slices.Equal(rc.Rules[0].ResourceNames, []string{"alertmanager:9093"}) || !slices.Equal(rc.Rules[0].Verbs, []string{"get"}) {
		t.Errorf("role apply config %+v", rc)
	}
	bc := roleBindingApplyConfig(bindings[0])
	if *bc.RoleRef.Kind != "Role" || *bc.Subjects[0].Name != "ro-sa" || *bc.Subjects[0].Namespace != "ro" {
		t.Errorf("binding apply config %+v", bc)
	}
}

func TestApplyServiceProxyRole(t *testing.T) {
	t.Parallel()

	clientset := fake.NewClientset()
	roles, bindings := serviceProxyRoles(options{
		saName: "ro-sa", namespace: "ro",
		serviceProxyGet: map[string][]string{"monitoring": {"alertmanager:9093"}},
	})
	for range 2 { // applying again changes nothing
		if err := applyServiceProxyRole(context.Background(), clientset, roles[0], bindings[0], io.Discard); err != nil {
			t.Fatalf("applyServiceProxyRole() error = %v", err)
		}
	}
	role, err := clientset.RbacV1().Roles("monitoring").Get(context.Background(), "ro-sa-service-proxy-get", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(role.Rules[0].ResourceNames, []string{"alertmanager:9093"}) {
		t.Errorf("role rules %+v", role.Rules)
	}
	binding, err := clientset.RbacV1().RoleBindings("monitoring").Get(context.Background(), "ro-sa-service-proxy-get", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if binding.RoleRef.Name != "ro-sa-service-proxy-get" || binding.Subjects[0].Namespace != "ro" {
		t.Errorf("binding %+v", binding)
	}
}

func TestPruneServiceProxyRoles(t *testing.T) {
	t.Parallel()

	const name = "ro-sa-service-proxy-get"
	ctx := context.Background()
	clientset := fake.NewClientset()
	all := map[string][]string{"monitoring": {"alertmanager:9093"}, "old": {"x:80"}}
	roles, bindings := serviceProxyRoles(options{saName: "ro-sa", namespace: "ro", serviceProxyGet: all})
	for i := range roles {
		if err := applyServiceProxyRole(ctx, clientset, roles[i], bindings[i], io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	// Same name, not created by this tool: kept.
	foreign := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "other"}}
	if _, err := clientset.RbacV1().Roles("other").Create(ctx, foreign, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := pruneServiceProxyRoles(ctx, clientset, name, map[string][]string{"monitoring": nil}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"monitoring", "other"} {
		if _, err := clientset.RbacV1().Roles(ns).Get(ctx, name, metav1.GetOptions{}); err != nil {
			t.Errorf("role in %s: %v", ns, err)
		}
	}
	if _, err := clientset.RbacV1().Roles("old").Get(ctx, name, metav1.GetOptions{}); err == nil {
		t.Error("role in old was not deleted")
	}
	if _, err := clientset.RbacV1().RoleBindings("old").Get(ctx, name, metav1.GetOptions{}); err == nil {
		t.Error("role binding in old was not deleted")
	}
	if _, err := clientset.RbacV1().RoleBindings("monitoring").Get(ctx, name, metav1.GetOptions{}); err != nil {
		t.Errorf("role binding in monitoring: %v", err)
	}
}
