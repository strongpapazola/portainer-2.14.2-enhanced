package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/jwt"
	"github.com/stretchr/testify/require"
)

func TestAuditAccessAndExport(t *testing.T) {
	t.Setenv("PORTAINER_AUDIT_RETENTION_DAYS", "30")
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	user := &portainer.User{Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(user))
	jwtService, err := jwt.NewService("1h", store)
	require.NoError(t, err)
	token, err := jwtService.GenerateToken(&portainer.TokenData{ID: user.ID, Role: user.Role, Username: user.Username})
	require.NoError(t, err)
	b := security.NewRequestBouncer(store, jwtService, nil)
	handler := security.AuditRequests(http.StripPrefix("/api", NewHandler(b, store)), store.AuditLog(), nil)
	for _, event := range []portainer.AuditLog{
		{Username: "test", Action: "login", Status: 422},
		{Username: "=formula", Action: "login", Status: 200, Success: true},
		{Username: "viewer", Action: "request", Path: "/api/endpoints/29/kubernetes/portainer/page", Status: 200, Success: true},
	} {
		require.NoError(t, store.AuditLog().Create(&event))
	}
	get := func(query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/audit/logs?"+query, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	response := get("type=auth&limit=1")
	require.Equal(t, 200, response.Code)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	var data listResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &data))
	require.Equal(t, 2, data.TotalCount)
	require.Equal(t, 30, data.RetentionDays)
	require.NotContains(t, response.Body.String(), "loki")
	require.Len(t, data.Logs, 1)
	require.Equal(t, "=formula", data.Logs[0].Username)
	require.Contains(t, get("type=auth&page=2&limit=1").Body.String(), "test")
	require.Contains(t, get("type=auth&format=csv").Body.String(), "'=formula")
	require.NotContains(t, get("type=auth&result=failure").Body.String(), "formula")
	require.Contains(t, get("type=activity&keyword=VIEWER").Body.String(), "viewer")
	require.Equal(t, 400, get("page=999999999999999999").Code)
	require.Equal(t, 400, get("from=5&to=2").Code)
	user.Role = portainer.StandardUserRole
	require.NoError(t, store.User().UpdateUser(user.ID, user))
	denied := get("format=csv")
	require.Equal(t, 403, denied.Code)
	require.False(t, strings.Contains(denied.Body.String(), "formula"))
	logs, err := store.AuditLog().AuditLogs()
	require.NoError(t, err)
	require.Equal(t, 403, logs[len(logs)-1].Status)
	require.Equal(t, user.ID, logs[len(logs)-1].UserID)
}
