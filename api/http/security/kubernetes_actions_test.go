package security

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
)

const (
	apps    = "/29/kubernetes/apis/apps/v1/namespaces/dev/"
	batch   = "/29/kubernetes/apis/batch/v1/namespaces/dev/"
	core    = "/29/kubernetes/api/v1/namespaces/dev/"
	console = "/websocket/pod?endpointId=29&namespace=dev&podName=web-1&containerName=app&command=%2Fbin%2Fsh"
)

func actionRequest(method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if method == http.MethodPatch {
		r.Header.Set("Content-Type", "application/json-patch+json")
	}
	if strings.HasPrefix(path, "/websocket/") {
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
	}
	return r
}

func TestGranularKubernetesOperations(t *testing.T) {
	actions := []portainer.Authorization{
		authorization.KubernetesWorkloadCreate, authorization.KubernetesWorkloadEdit,
		authorization.KubernetesWorkloadDelete, authorization.KubernetesWorkloadRestart, authorization.KubernetesPodExec,
	}
	for _, action := range actions {
		role, err := authorization.Builtins().CustomRole(1001, "test", "", []portainer.Authorization{action})
		require.NoError(t, err)
		for _, tc := range []struct {
			method, path string
			action       portainer.Authorization
		}{
			{"POST", apps + "deployments", authorization.KubernetesWorkloadCreate},
			{"POST", batch + "cronjobs", authorization.KubernetesWorkloadCreate},
			{"PUT", apps + "replicasets/web", authorization.KubernetesWorkloadEdit},
			{"PATCH", apps + "statefulsets/web", authorization.KubernetesWorkloadEdit},
			{"PATCH", batch + "jobs/demo", authorization.KubernetesWorkloadEdit},
			{"DELETE", apps + "daemonsets/web", authorization.KubernetesWorkloadDelete},
			{"DELETE", core + "pods/web-1", authorization.KubernetesWorkloadRestart},
			{"GET", console, authorization.KubernetesPodExec},
		} {
			require.Equal(t, action == tc.action, permits(role, 29, actionRequest(tc.method, tc.path)), "%s %s %s", action, tc.method, tc.path)
		}
	}
}

func TestScopedKubernetesOperations(t *testing.T) {
	_, ds, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	createRole := func(name string, actions ...portainer.Authorization) portainer.RoleID {
		t.Helper()
		role, err := authorization.Builtins().CustomRole(0, name, "", actions)
		require.NoError(t, err)
		require.NoError(t, ds.Role().Create(&role))
		return role.ID
	}
	all := createRole("all", authorization.KubernetesWorkloadCreate, authorization.KubernetesWorkloadEdit, authorization.KubernetesWorkloadDelete, authorization.KubernetesWorkloadRestart, authorization.KubernetesPodExec)
	onlyExec := createRole("console", authorization.KubernetesPodExec)
	ep := &portainer.Endpoint{ID: 29, Type: portainer.AgentOnKubernetesEnvironment, GroupID: 1, UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: all}}}
	ep.Kubernetes.Configuration.RestrictDefaultNamespace = true
	grant := func(id portainer.RoleID) portainer.K8sNamespaceAccessPolicy {
		return portainer.K8sNamespaceAccessPolicy{UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: id}}}
	}
	client := &namespaceClient{policies: map[string]portainer.K8sNamespaceAccessPolicy{
		"dev": grant(all), "prod": grant(authorization.ReadOnly), "qa": grant(onlyExec), "portainer": grant(all),
	}}
	b := NewRequestBouncer(ds, nil, nil)
	b.KubeClient = func(*portainer.Endpoint) (portainer.KubeClient, error) { return client, nil }
	check := func(r *http.Request, allowed bool) {
		t.Helper()
		r = r.WithContext(StoreTokenData(r, &portainer.TokenData{ID: 7, Role: portainer.StandardUserRole}))
		err := b.AuthorizedEndpointOperation(r, ep)
		require.Equal(t, allowed, err == nil, "%s %s: %v", r.Method, r.URL, err)
		if allowed {
			require.Nil(t, NamespaceRoles(r.Context(), 30))
		}
	}
	for _, tc := range []struct{ method, path string }{
		{"POST", apps + "deployments"}, {"PATCH", apps + "deployments/api"}, {"DELETE", batch + "jobs/job"},
		{"DELETE", core + "pods/web-1"}, {"GET", console},
	} {
		check(actionRequest(tc.method, tc.path), true)
		for _, other := range []string{"prod", "unassigned", "default", "portainer"} {
			check(actionRequest(tc.method, strings.Replace(tc.path, "dev", other, 1)), false)
		}
		check(actionRequest(tc.method, strings.Replace(tc.path, "29", "30", 1)), false)
	}
	check(actionRequest("GET", strings.Replace(console, "dev", "qa", 1)), true)
	check(actionRequest("POST", strings.Replace(apps, "dev", "qa", 1)+"deployments"), false)
	for _, tc := range []struct{ method, path string }{
		{"POST", apps + "deployments/api"}, {"DELETE", apps + "deployments"}, {"PATCH", apps + "deployments"},
		{"PATCH", apps + "deployments/api/scale"}, {"PATCH", apps + "deployments/api/status"},
		{"DELETE", apps + "deployments/../secrets"}, {"POST", apps + "jobs"}, {"POST", batch + "deployments"},
		{"POST", apps + "deployments?namespace=prod"}, {"POST", apps + "deployments?endpointId=30"},
		{"POST", apps + "deployments?namespace=dev&namespace=dev"}, {"POST", apps + "deployments%2Fweb"},
		{"POST", "/29/kubernetes/apis/apps/v1/deployments"}, {"POST", "/29/agent/kubernetes/apis/apps/v1/namespaces/dev/deployments"},
		{"POST", core + "pods"}, {"DELETE", core + "pods"}, {"DELETE", core + "pods/web?gracePeriodSeconds=0"},
		{"POST", core + "pods/web/eviction"}, {"POST", core + "pods/web/exec"}, {"GET", core + "pods/web/exec"},
		{"GET", core + "pods/web/log"}, {"GET", core + "pods/web/proxy"}, {"GET", core + "pods/web/attach"},
		{"POST", core + "pods/web/portforward"}, {"PATCH", core + "pods/web/ephemeralcontainers"},
		{"GET", core + "secrets"}, {"GET", core + "secrets/db"}, {"POST", core + "secrets"}, {"POST", core + "serviceaccounts/default/token"},
		{"POST", "/29/kubernetes/apis/rbac.authorization.k8s.io/v1/namespaces/dev/rolebindings"},
		{"POST", "/29/kubernetes/helm"}, {"POST", "/stacks"}, {"GET", "/websocket/kubernetes-shell?endpointId=29"},
		{"GET", "/websocket/exec?endpointId=29"}, {"GET", console + "&namespace=prod"}, {"GET", console + "&endpointId=30"},
		{"GET", console + "&podName=other"}, {"GET", console + "&containerName=other"}, {"GET", console + "&command=other"},
		{"GET", strings.Replace(console, "web-1", "..%2Fweb", 1)}, {"GET", strings.Replace(console, "pod?", "pod/other?", 1)},
		{"GET", strings.Replace(console, "app&", "&", 1)}, {"GET", strings.Replace(console, "namespace=dev", "namespace=", 1)},
		{"GET", console + "&nodeName=node"}, {"POST", console},
	} {
		check(actionRequest(tc.method, tc.path), false)
	}
	check(httptest.NewRequest("GET", console, nil), false)
	for _, header := range []string{"X-HTTP-Method-Override", "Impersonate-User", portainer.PortainerAgentTargetHeader} {
		for _, r := range []*http.Request{actionRequest("POST", apps+"deployments"), actionRequest("GET", console)} {
			r.Header.Set(header, "other")
			check(r, false)
		}
	}
	r := actionRequest("PATCH", apps+"deployments/app")
	r.Header.Set("Content-Type", "application/apply-patch+yaml")
	check(r, false)
	r = actionRequest("POST", apps+"deployments")
	r.Header.Set("Upgrade", "websocket")
	check(r, false)
	check(httptest.NewRequest("DELETE", core+"pods/web", strings.NewReader("{}")), false)
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: onlyExec}
	check(actionRequest("POST", apps+"deployments"), false)
	check(actionRequest("GET", console), true)
	client.policies["dev"] = grant(authorization.ReadOnly)
	check(actionRequest("GET", console), false)
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: authorization.Standard}
	client.policies["dev"] = grant(all)
	check(actionRequest("GET", console), true)
	check(actionRequest("GET", core+"secrets"), false)
	check(actionRequest("POST", core+"pods/web/exec"), false)
	delete(client.policies, "dev")
	check(actionRequest("GET", console), false)
	ep.Type = portainer.DockerEnvironment
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: all}
	check(actionRequest("GET", console), false)
	check(actionRequest("POST", apps+"deployments"), false)
}
