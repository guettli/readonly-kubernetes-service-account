package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

const (
	// fieldManager is the name under which the controller owns the rules of the ClusterRole
	// (server-side apply). Other tools, for example Flux, may own the other fields.
	fieldManager = "readonly-kubernetes-service-account"

	// syncKey is the only item in the work queue: every event leads to the same work.
	syncKey = "sync"

	// throttleDelay collects the events of a burst (for example a Helm chart which
	// installs ten CRDs) into one sync. The first event of a burst starts the timer, and
	// a CRD sends another event when it becomes Established, so nothing gets lost.
	throttleDelay = 2 * time.Second

	// The retry delays after a failed sync.
	retryBaseDelay = time.Second
	retryMaxDelay  = 5 * time.Minute

	healthReadHeaderTimeout = 5 * time.Second
	healthShutdownTimeout   = 5 * time.Second
)

// Changes to these resources can add or remove API groups and resources, so each of them
// triggers a new discovery. The ClusterRole is watched, too, so that the controller
// undoes manual changes of the rules.
var (
	crdGVR = schema.GroupVersionResource{
		Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions",
	}
	apiServiceGVR = schema.GroupVersionResource{
		Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices",
	}
	clusterRoleGVR = rbacv1.SchemeGroupVersion.WithResource("clusterroles")
)

// controllerOptions are the options of the controller subcommand.
type controllerOptions struct {
	roleName   string
	resync     time.Duration
	healthAddr string
}

// roleSyncer brings the rules of the ClusterRole up to date.
type roleSyncer struct {
	clientset kubernetes.Interface
	roleName  string
	logger    *slog.Logger
}

// sync discovers the API resources of the cluster and updates the rules of the
// ClusterRole when they differ. It reports whether it changed the ClusterRole.
func (s *roleSyncer) sync(ctx context.Context) (bool, error) {
	rules, failedGroups, err := buildReadonlyRules(ctx, discovery.ToDiscoveryInterfaceWithContext(s.clientset.Discovery()),
		func(message string) { s.logger.Warn("discovery problem", "detail", message) })
	if err != nil {
		return false, err
	}

	existing, err := s.clientset.RbacV1().ClusterRoles().Get(ctx, s.roleName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		// The controller may only change this one ClusterRole, so it cannot create it.
		return false, fmt.Errorf("ClusterRole %s does not exist. Apply the install manifest, or create it yourself", s.roleName)
	}
	if err != nil {
		return false, fmt.Errorf("get cluster role %s: %w", s.roleName, err)
	}
	if existing.AggregationRule != nil {
		// The aggregation controller of Kubernetes would overwrite the rules.
		return false, fmt.Errorf("ClusterRole %s has an aggregationRule: remove it, the controller manages the rules", s.roleName)
	}

	// An aggregated API which does not answer for a moment (for example metrics-server
	// during a restart) must not lose its rule.
	rules = keepRulesOfGroups(rules, existing.Rules, failedGroups)

	if equality.Semantic.DeepEqual(existing.Rules, rules) {
		return false, nil
	}

	// The resourceVersion makes the apply fail, instead of creating the ClusterRole
	// again, when somebody deleted it since the Get. The retry then reports the error.
	config := clusterRoleApplyConfig(s.roleName, rules).WithResourceVersion(existing.ResourceVersion)
	_, err = s.clientset.RbacV1().ClusterRoles().Apply(ctx, config,
		metav1.ApplyOptions{FieldManager: fieldManager, Force: true})
	if err != nil {
		return false, fmt.Errorf("apply rules of cluster role %s: %w", s.roleName, err)
	}

	added, removed := ruleChanges(existing.Rules, rules)
	s.logger.Info("updated ClusterRole", "name", s.roleName,
		"added", strings.Join(added, " "), "removed", strings.Join(removed, " "))
	return true, nil
}

// keepRulesOfGroups adds the existing rules of the given groups to the rules, unless the
// rules have a rule for the group already. The rules of the non-core groups stay sorted.
// It keeps only what the controller would grant itself (see sanitizedRule): somebody
// may have widened the rule by hand, and the controller must not keep that.
func keepRulesOfGroups(rules, existing []rbacv1.PolicyRule, groups []string) []rbacv1.PolicyRule {
	if len(groups) == 0 {
		return rules
	}
	hasGroup := map[string]bool{}
	for i := range rules {
		for _, group := range rules[i].APIGroups {
			hasGroup[group] = true
		}
	}
	added := false
	for i := range existing {
		rule := &existing[i]
		if len(rule.APIGroups) != 1 || !slices.Contains(groups, rule.APIGroups[0]) || hasGroup[rule.APIGroups[0]] {
			continue
		}
		kept, ok := sanitizedRule(rule)
		if !ok {
			continue
		}
		rules = append(rules, kept)
		hasGroup[rule.APIGroups[0]] = true
		added = true
	}
	if added {
		// The first rule is the one of the core group.
		slices.SortFunc(rules[1:], func(a, b rbacv1.PolicyRule) int {
			return strings.Compare(strings.Join(a.APIGroups, ","), strings.Join(b.APIGroups, ","))
		})
	}
	return rules
}

// sanitizedRule returns the rule with only the read verbs and the grantable resources.
// It is false when nothing is left, or when the group is not valid.
func sanitizedRule(rule *rbacv1.PolicyRule) (rbacv1.PolicyRule, bool) {
	if len(rule.APIGroups) != 1 || !isValidGroup(rule.APIGroups[0]) {
		return rbacv1.PolicyRule{}, false
	}
	resources := make([]string, 0, len(rule.Resources))
	for _, resource := range rule.Resources {
		if isGrantableGroupResource(rule.APIGroups[0], resource) {
			resources = append(resources, resource)
		}
	}
	if len(resources) == 0 {
		return rbacv1.PolicyRule{}, false
	}
	return rbacv1.PolicyRule{
		APIGroups: []string{rule.APIGroups[0]},
		Resources: resources,
		Verbs:     readVerbs(),
	}, true
}

// clusterRoleApplyConfig contains the rules and the created-by annotation: the field
// manager owns nothing else. The controller and "kubeconfig --apply" use the same
// config, so neither removes a field of the other.
func clusterRoleApplyConfig(name string, rules []rbacv1.PolicyRule) *rbacv1ac.ClusterRoleApplyConfiguration {
	config := rbacv1ac.ClusterRole(name).WithAnnotations(objectMeta(name, "").Annotations)
	for i := range rules {
		rule := &rules[i]
		ruleConfig := rbacv1ac.PolicyRule().
			WithAPIGroups(rule.APIGroups...).
			WithResources(rule.Resources...).
			WithVerbs(rule.Verbs...)
		if len(rule.ResourceNames) > 0 {
			ruleConfig.WithResourceNames(rule.ResourceNames...)
		}
		if len(rule.NonResourceURLs) > 0 {
			ruleConfig.WithNonResourceURLs(rule.NonResourceURLs...)
		}
		config.WithRules(ruleConfig)
	}
	return config
}

// ruleChanges lists the "group:resource" pairs which are new or gone. The core group is
// written as "core".
func ruleChanges(before, after []rbacv1.PolicyRule) (added, removed []string) {
	beforeSet := ruleEntries(before)
	afterSet := ruleEntries(after)
	for entry := range afterSet {
		if !beforeSet[entry] {
			added = append(added, entry)
		}
	}
	for entry := range beforeSet {
		if !afterSet[entry] {
			removed = append(removed, entry)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func ruleEntries(rules []rbacv1.PolicyRule) map[string]bool {
	entries := map[string]bool{}
	for i := range rules {
		rule := &rules[i]
		for _, group := range rule.APIGroups {
			if group == "" {
				group = "core"
			}
			for _, resource := range rule.Resources {
				entries[group+":"+resource] = true
			}
		}
	}
	return entries
}

// runController keeps the rules of the ClusterRole up to date until ctx is done.
func runController(ctx context.Context, opts controllerOptions, logger *slog.Logger) error {
	restConfig, _, err := loadClientConfig()
	if err != nil {
		return err
	}
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	metadataClient, err := metadata.NewForConfig(restConfig)
	if err != nil {
		return fmt.Errorf("create metadata client: %w", err)
	}

	syncer := &roleSyncer{clientset: clientset, roleName: opts.roleName, logger: logger}

	queue := workqueue.NewTypedRateLimitingQueue(
		workqueue.NewTypedItemExponentialFailureRateLimiter[string](retryBaseDelay, retryMaxDelay))
	defer queue.ShutDown()

	enqueue := func(any) { queue.AddAfter(syncKey, throttleDelay) }
	handler := cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueue,
		UpdateFunc: func(_, newObj any) { enqueue(newObj) },
		DeleteFunc: enqueue,
	}

	// Metadata informers are enough: an event only says "look again", and the whole
	// objects (CRDs can be large) are not needed.
	informers := []cache.SharedIndexInformer{
		metadatainformer.NewFilteredMetadataInformer(metadataClient, crdGVR, "", 0, cache.Indexers{}, nil).Informer(),
		metadatainformer.NewFilteredMetadataInformer(metadataClient, apiServiceGVR, "", 0, cache.Indexers{}, nil).Informer(),
		metadatainformer.NewFilteredMetadataInformer(metadataClient, clusterRoleGVR, "", 0, cache.Indexers{},
			func(listOptions *metav1.ListOptions) {
				listOptions.FieldSelector = fields.OneTermEqualSelector("metadata.name", opts.roleName).String()
			}).Informer(),
	}
	for _, informer := range informers {
		if _, err := informer.AddEventHandler(handler); err != nil {
			return fmt.Errorf("add event handler: %w", err)
		}
		go informer.RunWithContext(ctx)
	}

	var ready atomic.Bool
	if opts.healthAddr != "" {
		if err := startHealthServer(ctx, opts.healthAddr, &ready, logger); err != nil {
			return err
		}
	}

	// The periodic sync catches what no watch event announces, for example new core
	// resources after an upgrade of the API server.
	go func() {
		ticker := time.NewTicker(opts.resync)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				queue.Add(syncKey)
			}
		}
	}()

	go func() {
		<-ctx.Done()
		queue.ShutDown()
	}()

	logger.Info("controller started", "version", version, "clusterRole", opts.roleName, "resync", opts.resync.String())
	queue.Add(syncKey)
	for processNext(ctx, queue, syncer, &ready, logger) {
	}
	logger.Info("controller stopped")
	return nil
}

// processNext handles one item of the queue. It returns false when the queue shuts down.
func processNext(ctx context.Context, queue workqueue.TypedRateLimitingInterface[string], syncer *roleSyncer,
	ready *atomic.Bool, logger *slog.Logger,
) bool {
	key, shutdown := queue.Get()
	if shutdown {
		return false
	}
	defer queue.Done(key)

	if _, err := syncer.sync(ctx); err != nil {
		if ctx.Err() != nil {
			return false
		}
		// Not ready while the ClusterRole may be outdated.
		ready.Store(false)
		logger.Error("sync failed, will retry", "error", err, "failures", queue.NumRequeues(key)+1)
		queue.AddRateLimited(key)
		return true
	}
	queue.Forget(key)
	if !ready.Swap(true) {
		logger.Info("ClusterRole is up to date", "name", syncer.roleName)
	}
	return true
}

// startHealthServer serves /healthz (the process runs) and /readyz (the last sync
// succeeded).
func startHealthServer(ctx context.Context, addr string, ready *atomic.Bool, logger *slog.Logger) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "the last sync failed, or there was none yet", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "ok")
	})

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: healthReadHeaderTimeout}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("health server failed", "error", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthShutdownTimeout)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	return nil
}
