package main

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"
)

// serviceProxyGetFlag is the flag which lets the service account send GET requests to
// some Services, via the proxy of the API server.
const serviceProxyGetFlag = "allow-service-proxy-get"

// proxyName is the name of a Service in the URL of the proxy of the API server:
// [scheme:]name[:port], for example "alertmanager:9093" or "https:vault:8200".
var proxyName = regexp.MustCompile(`^((https?):)?([a-z]([-a-z0-9]*[a-z0-9])?)(:([a-z0-9]([-a-z0-9]*[a-z0-9])?))?$`)

// parseServiceProxyGet parses the values of --allow-service-proxy-get: <namespace>/<name>,
// with the name as in the URL of the proxy. It returns the names per namespace, sorted.
//
// RBAC compares the name in the URL with resourceNames as a string. So the rule for
// "alertmanager:9093" does not allow "alertmanager" (the default port) or
// "http:alertmanager:9093", and the other way round.
func parseServiceProxyGet(values []string) (map[string][]string, error) {
	byNamespace := map[string][]string{}
	for _, value := range values {
		namespace, name, ok := strings.Cut(value, "/")
		if !ok {
			return nil, fmt.Errorf("--%s %q: want <namespace>/<service>[:<port>], for example monitoring/alertmanager:9093",
				serviceProxyGetFlag, value)
		}
		if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
			return nil, fmt.Errorf("--%s %q: namespace: %s", serviceProxyGetFlag, value, strings.Join(errs, ", "))
		}
		m := proxyName.FindStringSubmatch(name)
		if len(m) < 4 || len(m[3]) > validation.DNS1035LabelMaxLength {
			return nil, fmt.Errorf("--%s %q: want the service as in the URL of the proxy: [http:|https:]<service>[:<port>]",
				serviceProxyGetFlag, value)
		}
		if !slices.Contains(byNamespace[namespace], name) {
			byNamespace[namespace] = append(byNamespace[namespace], name)
		}
	}
	for _, names := range byNamespace {
		slices.Sort(names)
	}
	return byNamespace, nil
}

// serviceProxyRoleName is the name of the Role and the RoleBinding in each namespace.
func serviceProxyRoleName(saName string) string {
	return saName + "-service-proxy-get"
}

// serviceProxyRoles returns a Role and a RoleBinding per namespace, sorted by namespace.
// They are Roles and not rules of the ClusterRole: in a ClusterRole, the resource name
// "alertmanager:9093" would allow every Service of that name, in every namespace.
func serviceProxyRoles(opts options) ([]*rbacv1.Role, []*rbacv1.RoleBinding) {
	name := serviceProxyRoleName(opts.saName)
	var roles []*rbacv1.Role
	var bindings []*rbacv1.RoleBinding
	for _, namespace := range slices.Sorted(maps.Keys(opts.serviceProxyGet)) {
		roles = append(roles, &rbacv1.Role{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
			ObjectMeta: objectMeta(name, namespace),
			Rules: []rbacv1.PolicyRule{{
				APIGroups:     []string{""},
				Resources:     []string{"services/proxy"},
				ResourceNames: opts.serviceProxyGet[namespace],
				// Only GET: the API server maps the HTTP method to the verb.
				Verbs: []string{"get"},
			}},
		})
		bindings = append(bindings, &rbacv1.RoleBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
			ObjectMeta: objectMeta(name, namespace),
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: opts.saName, Namespace: opts.namespace}},
		})
	}
	return roles, bindings
}

func roleApplyConfig(role *rbacv1.Role) *rbacv1ac.RoleApplyConfiguration {
	config := rbacv1ac.Role(role.Name, role.Namespace).WithAnnotations(role.Annotations)
	for _, rule := range role.Rules {
		config.WithRules(rbacv1ac.PolicyRule().
			WithAPIGroups(rule.APIGroups...).
			WithResources(rule.Resources...).
			WithResourceNames(rule.ResourceNames...).
			WithVerbs(rule.Verbs...))
	}
	return config
}

func roleBindingApplyConfig(binding *rbacv1.RoleBinding) *rbacv1ac.RoleBindingApplyConfiguration {
	config := rbacv1ac.RoleBinding(binding.Name, binding.Namespace).
		WithAnnotations(binding.Annotations).
		WithRoleRef(rbacv1ac.RoleRef().
			WithAPIGroup(binding.RoleRef.APIGroup).
			WithKind(binding.RoleRef.Kind).
			WithName(binding.RoleRef.Name))
	for _, s := range binding.Subjects {
		config.WithSubjects(rbacv1ac.Subject().WithKind(s.Kind).WithName(s.Name).WithNamespace(s.Namespace))
	}
	return config
}
