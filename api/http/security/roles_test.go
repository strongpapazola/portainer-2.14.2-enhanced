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
			require.Equal(t, want, permits(role, 29, req), "%v %s %s", role, tc.method, tc.path)
		}
	}
	req := httptest.NewRequest("GET", "/29/kubernetes/api/v1/pods", nil)
	req.Header.Set("Upgrade", "websocket")
	require.False(t, permits(authorization.ReadOnly, 29, req))
}

func TestEnvironmentRevocationAndHelm(t *testing.T) {
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	user := &portainer.User{Username: "viewer", Role: portainer.StandardUserRole}
	require.NoError(t, store.User().Create(user))
	group := &portainer.EndpointGroup{Name: "g", UserAccessPolicies: portainer.UserAccessPolicies{user.ID: {RoleID: authorization.ReadOnly}}}
	require.NoError(t, store.EndpointGroup().Create(group))
	ep := &portainer.Endpoint{ID: 29, GroupID: group.ID}
	require.NoError(t, store.Endpoint().Create(ep))
	b := NewRequestBouncer(store, nil, nil)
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
