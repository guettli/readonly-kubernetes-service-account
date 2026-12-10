package main

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
)

// newFakeCluster returns a fake clientset whose discovery knows the core group and the
// given non-core group versions.
func newFakeCluster(t *testing.T, groupVersions ...string) (*fake.Clientset, *fakediscovery.FakeDiscovery) {
	t.Helper()

	clientset := fake.NewClientset(&rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: defaultRoleName},
	})
	fakeDiscovery, ok := clientset.Discovery().(*fakediscovery.FakeDiscovery)
	if !ok {
		t.Fatal("discovery of the fake clientset is not a FakeDiscovery")
	}
	fakeDiscovery.Resources = []*metav1.APIResourceList{{
		GroupVersion: "v1",
		APIResources: []metav1.APIResource{
			{Name: "pods", Verbs: readVerbs()},
			{Name: "pods/exec", Verbs: []string{"get", "create"}},
			{Name: "secrets", Verbs: readVerbs()},
			{Name: "configmaps", Verbs: readVerbs()},
		},
	}}
	for _, groupVersion := range groupVersions {
		addGroupVersion(fakeDiscovery, groupVersion)
	}
	return clientset, fakeDiscovery
}

func addGroupVersion(fakeDiscovery *fakediscovery.FakeDiscovery, groupVersion string) {
	fakeDiscovery.Resources = append(fakeDiscovery.Resources, &metav1.APIResourceList{
		GroupVersion: groupVersion,
		APIResources: []metav1.APIResource{{Name: "things", Verbs: []string{"get", "list", "watch"}}},
	})
}

func newTestSyncer(clientset *fake.Clientset) *roleSyncer {
	return &roleSyncer{
		clientset: clientset,
		roleName:  defaultRoleName,
		logger:    slog.New(slog.DiscardHandler),
	}
}

func clusterRoleRules(t *testing.T, clientset *fake.Clientset) []rbacv1.PolicyRule {
	t.Helper()

	role, err := clientset.RbacV1().ClusterRoles().Get(context.Background(), defaultRoleName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get cluster role: %v", err)
	}
	return role.Rules
}

func TestSyncFillsEmptyClusterRole(t *testing.T) {
	t.Parallel()

	clientset, _ := newFakeCluster(t, "apps/v1")
	syncer := newTestSyncer(clientset)

	changed, err := syncer.sync(context.Background())
	if err != nil {
		t.Fatalf("sync() error = %v", err)
	}
	if !changed {
		t.Fatal("sync() changed = false, want true for an empty ClusterRole")
	}

	rules := clusterRoleRules(t, clientset)
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2: %+v", len(rules), rules)
	}
	if want := []string{"configmaps", "pods"}; !slices.Equal(rules[0].Resources, want) {
		t.Fatalf("core resources = %v, want %v", rules[0].Resources, want)
	}
	if want := []string{"apps"}; !slices.Equal(rules[1].APIGroups, want) {
		t.Fatalf("non-core groups = %v, want %v", rules[1].APIGroups, want)
	}
	if want := []string{"things"}; !slices.Equal(rules[1].Resources, want) {
		t.Fatalf("resources of apps = %v, want %v", rules[1].Resources, want)
	}

	changed, err = syncer.sync(context.Background())
	if err != nil {
		t.Fatalf("second sync() error = %v", err)
	}
	if changed {
		t.Fatal("second sync() changed = true, want false: nothing changed in the cluster")
	}
}

func TestSyncAddsNewAPIGroup(t *testing.T) {
	t.Parallel()

	clientset, fakeDiscovery := newFakeCluster(t, "apps/v1")
	syncer := newTestSyncer(clientset)
	if _, err := syncer.sync(context.Background()); err != nil {
		t.Fatalf("sync() error = %v", err)
	}

	// Somebody installs a CRD with a new API group.
	addGroupVersion(fakeDiscovery, "example.com/v1alpha1")

	changed, err := syncer.sync(context.Background())
	if err != nil {
		t.Fatalf("sync() error = %v", err)
	}
	if !changed {
		t.Fatal("sync() changed = false, want true after a new API group appeared")
	}
	rules := clusterRoleRules(t, clientset)
	if len(rules) != 3 || !slices.Equal(rules[2].APIGroups, []string{"example.com"}) {
		t.Fatalf("want a third rule for example.com, got %+v", rules)
	}
}

func TestNonCoreRulesLeaveOutDangerousResources(t *testing.T) {
	t.Parallel()

	_, fakeDiscovery := newFakeCluster(t)
	read := []string{"get", "list", "watch"}
	fakeDiscovery.Resources = append(fakeDiscovery.Resources,
		&metav1.APIResourceList{
			GroupVersion: "subresources.kubevirt.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "virtualmachineinstances/console", Verbs: []string{"get"}},
				{Name: "virtualmachineinstances/vnc", Verbs: []string{"get"}},
				{Name: "virtualmachineinstances/guestosinfo", Verbs: []string{"get"}},
				{Name: "virtualmachineinstances/vnc/screenshot", Verbs: []string{"get"}},
				{Name: "virtualmachineinstances/status", Verbs: []string{"get"}},
				{Name: "*", Verbs: read},
			},
		},
		&metav1.APIResourceList{
			GroupVersion: "example.com/v1",
			APIResources: []metav1.APIResource{
				{Name: "secrets", Verbs: read},
				{Name: "widgets", Verbs: read},
				{Name: "widgets/exec", Verbs: []string{"get"}},
				{Name: "reviews", Verbs: []string{"create"}},
			},
		},
		&metav1.APIResourceList{
			GroupVersion: "example.com/v2",
			APIResources: []metav1.APIResource{{Name: "gadgets", Verbs: read}},
		},
	)

	var warnings []string
	rules, _, err := nonCoreRules(context.Background(), fakeDiscovery, func(message string) {
		warnings = append(warnings, message)
	})
	if err != nil {
		t.Fatalf("nonCoreRules() error = %v", err)
	}
	// "*" and the nested subresource are not valid names.
	if len(warnings) != 2 {
		t.Fatalf("got warnings %q, want two about invalid names", warnings)
	}
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{"example.com"}, Resources: []string{"gadgets", "widgets"}, Verbs: read},
		{
			APIGroups: []string{"subresources.kubevirt.io"},
			Resources: []string{"virtualmachineinstances/status"}, Verbs: read,
		},
	}
	if len(rules) != len(want) {
		t.Fatalf("got %+v, want %+v", rules, want)
	}
	for i := range want {
		if !slices.Equal(rules[i].APIGroups, want[i].APIGroups) ||
			!slices.Equal(rules[i].Resources, want[i].Resources) ||
			!slices.Equal(rules[i].Verbs, want[i].Verbs) {
			t.Fatalf("rule %d = %+v, want %+v", i, rules[i], want[i])
		}
	}
}

func TestSyncUndoesManualChanges(t *testing.T) {
	t.Parallel()

	clientset, _ := newFakeCluster(t, "apps/v1")
	syncer := newTestSyncer(clientset)
	if _, err := syncer.sync(context.Background()); err != nil {
		t.Fatalf("sync() error = %v", err)
	}

	role, err := clientset.RbacV1().ClusterRoles().Get(context.Background(), defaultRoleName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get cluster role: %v", err)
	}
	role.Rules = append(role.Rules, rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"},
	})
	if _, err := clientset.RbacV1().ClusterRoles().Update(context.Background(), role, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update cluster role: %v", err)
	}

	changed, err := syncer.sync(context.Background())
	if err != nil {
		t.Fatalf("sync() error = %v", err)
	}
	if !changed {
		t.Fatal("sync() changed = false, want true after a manual change")
	}
	for _, rule := range clusterRoleRules(t, clientset) {
		if slices.Contains(rule.Resources, "secrets") {
			t.Fatalf("secrets are still in the rules: %+v", rule)
		}
	}
}

func TestSyncNeedsExistingClusterRole(t *testing.T) {
	t.Parallel()

	clientset, _ := newFakeCluster(t)
	if err := clientset.RbacV1().ClusterRoles().Delete(context.Background(), defaultRoleName, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete cluster role: %v", err)
	}

	_, err := newTestSyncer(clientset).sync(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("sync() error = %v, want an error which says that the ClusterRole does not exist", err)
	}
}

func TestRuleChanges(t *testing.T) {
	t.Parallel()

	before := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods", "nodes"}},
		{APIGroups: []string{"apps", "old.example.com"}, Resources: []string{"*"}},
	}
	after := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods", "events"}},
		{APIGroups: []string{"apps", "new.example.com"}, Resources: []string{"*"}},
	}

	added, removed := ruleChanges(before, after)
	if want := []string{"core:events", "new.example.com:*"}; !slices.Equal(added, want) {
		t.Fatalf("added = %v, want %v", added, want)
	}
	if want := []string{"core:nodes", "old.example.com:*"}; !slices.Equal(removed, want) {
		t.Fatalf("removed = %v, want %v", removed, want)
	}
}

func TestParseArgsController(t *testing.T) {
	t.Parallel()

	parsed, err := parseArgs([]string{"controller", "--resync", "1m", "--health-addr", ":8081"}, io.Discard)
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if parsed.controller == nil {
		t.Fatal("parseArgs() did not parse the controller command")
	}
	opts := *parsed.controller
	if opts.roleName != defaultRoleName {
		t.Fatalf("opts.roleName = %q, want %q", opts.roleName, defaultRoleName)
	}
	if opts.resync != time.Minute {
		t.Fatalf("opts.resync = %s, want 1m", opts.resync)
	}
	if opts.healthAddr != ":8081" {
		t.Fatalf("opts.healthAddr = %q, want %q", opts.healthAddr, ":8081")
	}
}

func TestParseArgsControllerRejectsShortResync(t *testing.T) {
	t.Parallel()

	if _, err := parseArgs([]string{"controller", "--resync", "1s"}, io.Discard); err == nil {
		t.Fatal("parseArgs() error = nil, want an error for a resync of one second")
	}
}

func TestParseArgsControllerTakesNoArguments(t *testing.T) {
	t.Parallel()

	if _, err := parseArgs([]string{"controller", "some-sa"}, io.Discard); err == nil {
		t.Fatal("parseArgs() error = nil, want an error for an argument")
	}
}

func TestKeepRulesOfGroups(t *testing.T) {
	t.Parallel()

	read := []string{"get", "list", "watch"}
	rules := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: read},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: read},
		{APIGroups: []string{"zoo.example.com"}, Resources: []string{"animals"}, Verbs: read},
	}
	existing := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: read},
		{APIGroups: []string{"metrics.k8s.io"}, Resources: []string{"nodes", "pods"}, Verbs: read},
		{APIGroups: []string{"gone.example.com"}, Resources: []string{"things"}, Verbs: read},
	}

	got := keepRulesOfGroups(rules, existing, []string{"metrics.k8s.io"})
	var groups []string
	for i := range got {
		groups = append(groups, got[i].APIGroups[0])
	}
	if want := []string{"", "apps", "metrics.k8s.io", "zoo.example.com"}; !slices.Equal(groups, want) {
		t.Fatalf("groups = %q, want %q", groups, want)
	}
}

func TestKeepRulesOfGroupsDropsWidenedRules(t *testing.T) {
	t.Parallel()

	read := []string{"get", "list", "watch"}
	rules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: read}}
	existing := []rbacv1.PolicyRule{
		// Widened by hand: all verbs, a wildcard and a console subresource.
		{
			APIGroups: []string{"metrics.k8s.io"},
			Resources: []string{"pods", "*", "pods/console", "secrets"},
			Verbs:     []string{"*"},
		},
		{APIGroups: []string{"*"}, Resources: []string{"pods"}, Verbs: read},
	}

	got := keepRulesOfGroups(rules, existing, []string{"metrics.k8s.io", "*"})
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: read},
		{APIGroups: []string{"metrics.k8s.io"}, Resources: []string{"pods"}, Verbs: read},
	}
	if !equality.Semantic.DeepEqual(got, want) {
		t.Fatalf("keepRulesOfGroups() = %+v, want %+v", got, want)
	}
}

func TestSyncRejectsAggregationRule(t *testing.T) {
	t.Parallel()

	clientset, _ := newFakeCluster(t, "apps/v1")
	role, err := clientset.RbacV1().ClusterRoles().Get(t.Context(), defaultRoleName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	role.AggregationRule = &rbacv1.AggregationRule{}
	if _, err := clientset.RbacV1().ClusterRoles().Update(t.Context(), role, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = newTestSyncer(clientset).sync(t.Context())
	if err == nil || !strings.Contains(err.Error(), "aggregationRule") {
		t.Fatalf("sync() error = %v, want an error about the aggregationRule", err)
	}
}
