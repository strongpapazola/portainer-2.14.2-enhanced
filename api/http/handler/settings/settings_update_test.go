package settings

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/jwt"
	"github.com/stretchr/testify/require"
)

func TestOAuthMappingSettings(t *testing.T) {
	_, store, teardown := datastore.MustNewTestStore(true, false)
	defer teardown()
	require.NoError(t, store.Settings().UpdateSettings(&portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationOAuth,
		OAuthSettings:        portainer.OAuthSettings{ClientSecret: "private-client", KubeSecretKey: []byte("private-key")},
		LDAPSettings:         portainer.LDAPSettings{Password: "private-password"},
		AgentSecret:          "private-agent",
		FDOConfiguration:     portainer.FDOConfiguration{OwnerPassword: "private-owner"},
		OpenAMTConfiguration: portainer.OpenAMTConfiguration{
			MPSPassword: "private-mps", MPSToken: "private-token",
			CertFileContent: "private-certificate", CertFilePassword: "private-cert-password",
		},
	}))
	team := &portainer.Team{Name: "Engineering"}
	require.NoError(t, store.Team().Create(team))
	signer, err := jwt.NewService("1h", store)
	require.NoError(t, err)
	h := NewHandler(security.NewRequestBouncer(store, signer, apikey.NewAPIKeyService(nil, nil)), demo.NewService())
	h.DataStore = store
	h.FileService, err = filesystem.NewService(t.TempDir(), "")
	require.NoError(t, err)

	createSession := func(name string, role portainer.UserRole) string {
		t.Helper()
		user := &portainer.User{Username: name, Role: role}
		require.NoError(t, store.User().Create(user))
		token, err := signer.GenerateToken(&portainer.TokenData{Username: name, Role: role, ID: user.ID})
		require.NoError(t, err)
		return token
	}
	admin := createSession("admin", portainer.AdministratorRole)
	standard := createSession("standard", portainer.StandardUserRole)
	config := portainer.OAuthSettings{
		AccessTokenURI: "https://provider.test/token", ResourceURI: "https://provider.test/me", UserIdentifier: "sub",
		OAuthAutoMapTeamMemberships: true,
		TeamMemberships: &portainer.OAuthTeamMemberships{OAuthClaimName: "groups", OAuthClaimMappings: []portainer.OAuthClaimMapping{
			{ClaimValRegex: "developers", Team: team.ID},
		}},
	}
	request := func(method, path, token string, want int) []byte {
		t.Helper()
		body, err := json.Marshal(settingsUpdatePayload{OAuthSettings: &config})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(w, r)
		require.Equal(t, want, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), "private-")
		return w.Body.Bytes()
	}

	request(http.MethodPut, "/settings", "", http.StatusUnauthorized)
	request(http.MethodPut, "/settings", standard, http.StatusForbidden)
	request(http.MethodGet, "/settings", standard, http.StatusForbidden)
	config.TeamMemberships.OAuthClaimMappings[0].Team = team.ID + 1
	request(http.MethodPut, "/settings", admin, http.StatusBadRequest)
	config.TeamMemberships.OAuthClaimMappings[0].Team = team.ID
	config.TeamMemberships.OAuthClaimMappings[0].ClaimValRegex = "["
	request(http.MethodPut, "/settings", admin, http.StatusBadRequest)
	persisted, err := store.Settings().Settings()
	require.NoError(t, err)
	require.False(t, persisted.OAuthSettings.OAuthAutoMapTeamMemberships)

	config.TeamMemberships.OAuthClaimMappings[0].ClaimValRegex = "developers"
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		var result settingsResponse
		require.NoError(t, json.Unmarshal(request(method, "/settings", admin, http.StatusOK), &result))
		require.Equal(t, config, result.OAuthSettings)
		require.True(t, result.AgentSecretConfigured)
		require.Empty(t, result.AgentSecret)
	}
	persisted, err = store.Settings().Settings()
	require.NoError(t, err)
	require.Equal(t, "private-client", persisted.OAuthSettings.ClientSecret)
	require.Equal(t, "private-agent", persisted.AgentSecret)
	require.Equal(t, "private-token", persisted.OpenAMTConfiguration.MPSToken)
	require.Equal(t, []byte("private-key"), persisted.OAuthSettings.KubeSecretKey)
	public := request(http.MethodGet, "/settings/public", "", http.StatusOK)
	require.NotContains(t, string(public), "developers")
	require.NotContains(t, string(public), "OAuthClaim")
	require.NotContains(t, string(public), "AgentSecret")

	persisted.AgentSecret = ""
	require.NoError(t, store.Settings().UpdateSettings(persisted))
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		var result map[string]interface{}
		require.NoError(t, json.Unmarshal(request(method, "/settings", admin, http.StatusOK), &result))
		require.Equal(t, false, result["AgentSecretConfigured"])
	}
}
