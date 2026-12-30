package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/middlewares"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
)

func TestEnvironmentOperations(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		allowed      []portainer.RoleID
	}{
		{"GET", "/29/kubernetes/api/v1/pods", []portainer.RoleID{1, 2, 3, 4, 5}},
		{"GET", "/29/kubernetes/portainer/page?view=dashboard", []portainer.RoleID{1, 2, 3, 4, 5}},
		{"GET", "/29/kubernetes/api/v1/namespaces/dev/pods/api/log", []portainer.RoleID{1, 2, 3, 5}},
		{"GET", "/29/kubernetes/api/v1/namespaces/dev/secrets", []portainer.RoleID{1, 3}},
		{"GET", "/29/kubernetes/api/v1/namespaces/dev/pods/app/proxy/status", []portainer.RoleID{1, 3}},
		{"GET", "/29/agent/docker/containers/demo/attach/ws", []portainer.RoleID{1, 3}},
		{"GET", "/websocket/kubernetes-shell", []portainer.RoleID{1, 3}},
		{"GET", "/websocket/exec", []portainer.RoleID{1, 3}},
		{"GET", "/stacks/2/file", []portainer.RoleID{1, 3}},
		{"PUT", "/kubernetes/29/namespaces/a/system", []portainer.RoleID{1}},
		{"POST", "/29/docker/v1.41/containers/demo/restart", []portainer.RoleID{1, 3, 5}},
		{"POST", "/29/agent/docker/containers/demo/unpause", []portainer.RoleID{1, 3, 5}},
		{"POST", "/30/docker/containers/demo/restart", []portainer.RoleID{1, 3}},
		{"POST", "/29/docker/containers/demo/exec", []portainer.RoleID{1, 3}},
		{"DELETE", "/29/docker/containers/demo", []portainer.RoleID{1, 3}},
		{"POST", "/29/kubernetes/helm", []portainer.RoleID{1, 3}},
		{"PATCH", "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments/api/scale", []portainer.RoleID{1, 3, 5}},
		{"PATCH", "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments/api", []portainer.RoleID{1, 3}},
		{"POST", "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments", []portainer.RoleID{1, 3}},
		{"PUT", "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments/api", []portainer.RoleID{1, 3}},
		{"DELETE", "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments/api", []portainer.RoleID{1, 3}},
		{"DELETE", "/29/kubernetes/api/v1/namespaces/dev/pods/api", []portainer.RoleID{1, 3}},
		{"POST", "/29/kubernetes/api/v1/namespaces/dev/pods/api/exec", []portainer.RoleID{1, 3}},
		{"POST", "/stacks/1/start", []portainer.RoleID{1, 3}},
	} {
		for _, role := range []portainer.RoleID{0, 1, 2, 3, 4, 5, 99} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			want := false
			for _, allowed := range tc.allowed {
				if role == allowed {
					want = true
				}
			}
			require.Equal(t, want, permits(authorization.Builtins()[role], 29, req), "%v %s %s", role, tc.method, tc.path)
		}
	}
	req := httptest.NewRequest("GET", "/29/kubernetes/api/v1/pods", nil)
	req.Header.Set("Upgrade", "websocket")
	require.False(t, permits(authorization.Builtins()[authorization.ReadOnly], 29, req))
}

func TestEnvironmentRevocationAndHelm(t *testing.T) {
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	user := &portainer.User{Username: "viewer", Role: portainer.StandardUserRole}
	require.NoError(t, store.User().Create(user))
	group := &portainer.EndpointGroup{Name: "g", UserAccessPolicies: portainer.UserAccessPolicies{user.ID: {RoleID: authorization.ReadOnly}}}
	require.NoError(t, store.EndpointGroup().Create(group))
	ep := &portainer.Endpoint{ID: 29, Type: portainer.AgentOnKubernetesEnvironment, GroupID: group.ID}
	require.NoError(t, store.Endpoint().Create(ep))
	b := NewRequestBouncer(store, nil, nil)
	b.KubeClient = func(*portainer.Endpoint) (portainer.KubeClient, error) { return &namespaceClient{}, nil }
	request := func(method string) *http.Request {
		r := httptest.NewRequest(method, "/29/kubernetes/helm", nil)
		return r.WithContext(StoreTokenData(r, &portainer.TokenData{ID: user.ID, Role: user.Role}))
	}
	read := request("GET")
	require.NoError(t, b.AuthorizedEndpointOperation(read, ep))
	require.Equal(t, authorization.ReadOnly, EnvironmentRole(read.Context(), ep.ID))
	require.Zero(t, EnvironmentRole(read.Context(), ep.ID+1))
	require.Error(t, b.AuthorizedEndpointOperation(request("POST"), ep))
	router := mux.NewRouter()
	router.Use(middlewares.WithEndpoint(store.Endpoint(), "id"))
	router.Handle("/{id}/kubernetes/helm", b.mwUpgradeToRestrictedRequest(testHandler200))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request("POST"))
	require.Equal(t, http.StatusForbidden, w.Code)
	group.UserAccessPolicies[user.ID] = portainer.AccessPolicy{}
	require.NoError(t, store.EndpointGroup().UpdateEndpointGroup(group.ID, group))
	require.NoError(t, b.AuthorizedEndpointOperation(request("POST"), ep))
	delete(group.UserAccessPolicies, user.ID)
	require.NoError(t, store.EndpointGroup().UpdateEndpointGroup(group.ID, group))
	require.Error(t, b.AuthorizedEndpointOperation(request("GET"), ep))
}

type namespaceClient struct {
	portainer.KubeClient
	policies map[string]portainer.K8sNamespaceAccessPolicy
}

func (c *namespaceClient) GetNamespaceAccessPolicies() (map[string]portainer.K8sNamespaceAccessPolicy, error) {
	return c.policies, nil
}

func TestEffectiveNamespacePermissions(t *testing.T) {
	_, ds, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	c := authorization.Builtins()
	role, err := c.CustomRole(0, "Scaler", "", []portainer.Authorization{authorization.KubernetesScale, portainer.OperationDockerContainerRestart})
	require.NoError(t, err)
	require.NoError(t, ds.Role().Create(&role))
	require.True(t, permits(role, 29, httptest.NewRequest("POST", "/29/docker/containers/demo/restart", nil)))
	require.False(t, permits(role, 29, httptest.NewRequest("POST", "/29/docker/containers/demo/stop", nil)))
	require.False(t, permits(role, 29, httptest.NewRequest("GET", "/29/docker/containers/demo/logs", nil)))
	ep := &portainer.Endpoint{ID: 29, Type: portainer.AgentOnKubernetesEnvironment, GroupID: 1, UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: authorization.Standard}}}
	b := NewRequestBouncer(ds, nil, nil)
	client := &namespaceClient{policies: map[string]portainer.K8sNamespaceAccessPolicy{
		"dev":  {UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: role.ID}}},
		"prod": {UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: authorization.ReadOnly}}},
		"qa":   {UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: authorization.Helpdesk}}},
		"old":  {UserAccessPolicies: portainer.UserAccessPolicies{7: {}}},
	}}
	b.KubeClient = func(*portainer.Endpoint) (portainer.KubeClient, error) { return client, nil }
	check := func(method, path string, allowed bool) *http.Request {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r = r.WithContext(StoreTokenData(r, &portainer.TokenData{ID: 7, Role: portainer.StandardUserRole}))
		err := b.AuthorizedEndpointOperation(r, ep)
		require.Equal(t, allowed, err == nil, "%s %s: %v", method, path, err)
		return r
	}
	const base = "/29/kubernetes/api/v1/namespaces/"
	const scale = "/29/kubernetes/apis/apps/v1/namespaces/dev/deployments/web/scale"
	check("PATCH", scale, true)
	check("DELETE", base+"dev/pods/test", false)
	check("GET", base+"prod/pods", true)
	check("GET", base+"prod/secrets", false)
	check("GET", base+"prod/pods/test/log", false)
	check("GET", base+"qa/pods/test/log", true)
	check("GET", base+"private/pods", false)
	check("GET", "/29/kubernetes/api/v1/pods", false)
	check("GET", "/29/kubernetes/api/v1/namespaces?watch=true", false)
	check("GET", "/29/agent/kubernetes/api/v1/namespaces/private/pods", false)
	check("GET", "/websocket/pod?namespace=prod", false)
	check("GET", "/websocket/pod?namespace=old", true)
	check("GET", "/websocket/kubernetes-shell", false)
	check("POST", base+"default/pods", true)
	ep.Kubernetes.Configuration.RestrictDefaultNamespace = true
	check("POST", base+"default/pods", false)
	ctx := check("GET", "/29/kubernetes/portainer/page", true).Context()
	require.False(t, NamespaceVisible(ctx, "private"))
	require.False(t, AllowsPageRead(ctx, "/api/v1/namespaces/dev/pods/web/log", false))
	require.True(t, AllowsPageRead(ctx, "/api/v1/namespaces/qa/pods/web/log", false))
	require.False(t, AllowsPageRead(ctx, "/api/v1/namespaces/private/configmaps", true))
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: authorization.ReadOnly}
	check("PATCH", scale, false)
	check("GET", base+"qa/pods/test/log", false)
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: authorization.Standard}
	ep.UserAccessPolicies[7] = portainer.AccessPolicy{RoleID: authorization.EnvironmentAdmin}
	check("PUT", "/kubernetes/29/namespaces/prod/access", false)
	check("PUT", "/kubernetes/29/namespaces/private/access", false)
	delete(client.policies, "dev")
	check("GET", base+"dev/pods", false)
}
