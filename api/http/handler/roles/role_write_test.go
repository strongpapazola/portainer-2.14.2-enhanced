package roles

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/portainer/portainer/api/jwt"
	"github.com/stretchr/testify/require"
)

func TestRoleLifecycle(t *testing.T) {
	_, ds, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	user := &portainer.User{Username: "tester", Role: portainer.AdministratorRole}
	require.NoError(t, ds.User().Create(user))
	jwtService, err := jwt.NewService("1h", ds)
	require.NoError(t, err)
	token, err := jwtService.GenerateToken(&portainer.TokenData{ID: user.ID, Role: user.Role})
	require.NoError(t, err)
	h := NewHandler(security.NewRequestBouncer(ds, jwtService, nil))
	h.DataStore = ds
	run := func(method, path, payload string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/roles"+path, strings.NewReader(payload))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, want, w.Code, w.Body.String())
		return w.Body.String()
	}
	const payload = `{"Name":"Support","Actions":["KubernetesPodLogs","DockerContainerRestart"]}`
	run("POST", "", `{"Name":"Support","Actions":["DockerContainerExec"]}`, 400)
	run("POST", "", `{"Name":"Support","Custom":true,"Id":1}`, 400)
	run("PUT", "/1", payload, 404)
	run("DELETE", "/3", "", 404)
	var role portainer.Role
	require.NoError(t, json.Unmarshal([]byte(run("POST", "", payload, 200)), &role))
	require.True(t, role.Custom)
	require.Greater(t, int(role.ID), 1000)
	require.True(t, role.Authorizations[authorization.KubernetesLogs])
	require.False(t, role.Authorizations[authorization.KubernetesScale])
	run("POST", "", `{"Name":" support "}`, 409)
	path := "/" + strconv.Itoa(int(role.ID))
	run("PUT", path, `{"Name":"Monitor","Actions":["KubernetesWorkloadScale"]}`, 200)
	require.Contains(t, run("GET", "", "", 200), "Monitor")
	c, err := authorization.LoadCatalog(ds)
	require.NoError(t, err)
	require.True(t, c[role.ID].Authorizations[authorization.KubernetesScale])
	require.False(t, c[role.ID].Authorizations[authorization.KubernetesLogs])
	g := &portainer.EndpointGroup{Name: "g", TeamAccessPolicies: portainer.TeamAccessPolicies{8: {RoleID: role.ID}}}
	require.NoError(t, ds.EndpointGroup().Create(g))
	run("DELETE", path, "", 409)
	g.TeamAccessPolicies = nil
	require.NoError(t, ds.EndpointGroup().UpdateEndpointGroup(g.ID, g))
	run("DELETE", path, "", 204)
	require.NotContains(t, run("GET", "", "", 200), "Monitor")
	user.Role = portainer.StandardUserRole
	require.NoError(t, ds.User().UpdateUser(user.ID, user))
	run("POST", "", payload, 403)
	run("GET", "", "", 403)
}
