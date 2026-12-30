package cli

import (
	"context"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestNamespacePolicyReconciliation(t *testing.T) {
	ctx := context.Background()
	f := fake.NewSimpleClientset(&v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "one"}}, &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "two"}})
	k := &KubeClient{cli: f, instanceID: "unit", lock: &sync.Mutex{}}
	first := portainer.K8sNamespaceAccessPolicy{UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: 1002}}}
	second := portainer.K8sNamespaceAccessPolicy{TeamAccessPolicies: portainer.TeamAccessPolicies{3: {RoleID: 4}}}
	require.NoError(t, k.SetNamespacePolicy("one", first))
	require.NoError(t, k.SetNamespacePolicy("two", second))
	policies, err := k.GetNamespaceAccessPolicies()
	require.NoError(t, err)
	require.Equal(t, first, policies["one"])
	require.Equal(t, second, policies["two"])
	require.NoError(t, k.SetNamespacePolicy("one", portainer.K8sNamespaceAccessPolicy{}))
	policies, err = k.GetNamespaceAccessPolicies()
	require.NoError(t, err)
	require.NotContains(t, policies, "one")
	require.Equal(t, second, policies["two"])
	const sa = "test-account"
	require.NoError(t, k.setupNamespaceAccesses(sa, map[string]portainer.K8sNamespacePermission{"one": {Edit: true}}))
	require.NoError(t, k.setupNamespaceAccesses(sa, map[string]portainer.K8sNamespacePermission{"one": {Scale: true}, "two": {Logs: true}}))
	rb, err := f.RbacV1().RoleBindings("one").Get(ctx, namespaceClusterRoleBindingName("one", "unit"), metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, rb.Subjects)
	for _, ns := range []string{"one", "two"} {
		role, err := f.RbacV1().Roles(ns).Get(ctx, "portainer-access-"+sa, metav1.GetOptions{})
		require.NoError(t, err)
		foundLog, foundScale := false, false
		for _, rule := range role.Rules {
			require.NotContains(t, rule.Resources, "secrets")
			require.NotContains(t, rule.Resources, "pods/exec")
			for _, resource := range rule.Resources {
				if resource == "pods/log" {
					foundLog = true
				}
				for _, verb := range rule.Verbs {
					if verb == "update" || verb == "patch" {
						foundScale = true
						require.Contains(t, resource, "/scale")
					}
				}
			}
		}
		require.Equal(t, ns == "two", foundLog)
		require.Equal(t, ns == "one", foundScale)
	}
	require.NoError(t, k.setupNamespaceAccesses(sa, map[string]portainer.K8sNamespacePermission{
		"one": {WorkloadCreate: true, WorkloadEdit: true, WorkloadDelete: true, WorkloadRestart: true, PodExec: true},
	}))
	role, err := f.RbacV1().Roles("one").Get(ctx, "portainer-access-"+sa, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, namespaceRules(portainer.K8sNamespacePermission{
		WorkloadCreate: true, WorkloadEdit: true, WorkloadDelete: true, WorkloadRestart: true, PodExec: true,
	}), role.Rules)
	rb, err = f.RbacV1().RoleBindings("one").Get(ctx, namespaceClusterRoleBindingName("one", "unit"), metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, rb.Subjects)
	require.NoError(t, k.setupNamespaceAccesses(sa, nil))
	for _, ns := range []string{"one", "two"} {
		_, err = f.RbacV1().RoleBindings(ns).Get(ctx, "portainer-access-"+sa, metav1.GetOptions{})
		require.True(t, kerrors.IsNotFound(err))
	}
}

func TestGranularNamespaceRules(t *testing.T) {
	// Compare every write, including its API group. No wildcards or extra verbs.
	for _, tc := range []struct {
		permission portainer.K8sNamespacePermission
		verbs      []string
		resource   string
	}{
		{portainer.K8sNamespacePermission{}, nil, ""},
		{portainer.K8sNamespacePermission{WorkloadCreate: true}, []string{"create"}, ""},
		{portainer.K8sNamespacePermission{WorkloadEdit: true}, []string{"update", "patch"}, ""},
		{portainer.K8sNamespacePermission{WorkloadDelete: true}, []string{"delete"}, ""},
		{portainer.K8sNamespacePermission{WorkloadRestart: true}, []string{"create"}, "pods/eviction"},
		{portainer.K8sNamespacePermission{PodExec: true}, []string{"create"}, "pods/exec"},
	} {
		got := map[string][]string{}
		for _, rule := range namespaceRules(tc.permission) {
			require.Len(t, rule.APIGroups, 1)
			for _, resource := range rule.Resources {
				require.NotContains(t, []string{"*", "secrets", "pods/attach", "pods/proxy", "pods/portforward", "serviceaccounts/token", "pods/log"}, resource)
				for _, verb := range rule.Verbs {
					switch verb {
					case "get", "list", "watch":
						continue
					}
					key := rule.APIGroups[0] + "/" + resource
					got[key] = append(got[key], verb)
				}
			}
		}
		want := map[string][]string{}
		if tc.resource != "" {
			want["/"+tc.resource] = tc.verbs
		} else if len(tc.verbs) > 0 {
			for _, key := range []string{"apps/deployments", "apps/replicasets", "apps/statefulsets", "apps/daemonsets", "batch/jobs", "batch/cronjobs"} {
				want[key] = tc.verbs
			}
		}
		require.Equal(t, want, got, "%+v", tc.permission)
	}
}
