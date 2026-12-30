package teams

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/handler/settings"
	"github.com/portainer/portainer/api/http/security"
	"github.com/stretchr/testify/require"
)

type testAdminJWT struct {
	dataservices.JWTService
	id portainer.UserID
}

func (j testAdminJWT) ParseAndVerifyToken(string) (*portainer.TokenData, error) {
	return &portainer.TokenData{ID: j.id}, nil
}

func TestTeamDeleteCleansOAuthSettings(t *testing.T) {
	_, store, teardown := datastore.MustNewTestStore(true, false)
	defer teardown()
	admin := &portainer.User{Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))
	bouncer := security.NewRequestBouncer(store, testAdminJWT{id: admin.ID}, nil)
	teamsHandler := NewHandler(bouncer)
	teamsHandler.DataStore = store
	settingsHandler := settings.NewHandler(bouncer, demo.NewService())
	settingsHandler.DataStore = store
	files, err := filesystem.NewService(t.TempDir(), "")
	require.NoError(t, err)
	settingsHandler.FileService = files

	for _, name := range []string{"Engineering", "Support", "Default"} {
		require.NoError(t, store.Team().Create(&portainer.Team{Name: name}))
	}
	config := portainer.OAuthSettings{
		AccessTokenURI: "https://provider.test/token", ResourceURI: "https://provider.test/me", UserIdentifier: "sub",
		OAuthAutoCreateUsers: true, OAuthAutoMapTeamMemberships: true, DefaultTeamID: 3,
		TeamMemberships: &portainer.OAuthTeamMemberships{OAuthClaimName: "groups", OAuthClaimMappings: []portainer.OAuthClaimMapping{
			{ClaimValRegex: "support", Team: 2},
			{ClaimValRegex: "engineering", Team: 1},
			{ClaimValRegex: "helpdesk", Team: 2},
		}},
	}
	require.NoError(t, store.Settings().UpdateSettings(&portainer.Settings{OAuthSettings: config}))
	require.NoError(t, store.TeamMembership().Create(&portainer.TeamMembership{
		UserID: 2, TeamID: 2, Role: portainer.TeamMember, OAuthOrigin: &portainer.OAuthMembershipOrigin{UserID: 2, TeamID: 2},
	}))
	manual := portainer.TeamMembership{UserID: 2, TeamID: 3, Role: portainer.TeamLeader}
	require.NoError(t, store.TeamMembership().Create(&manual))

	deleteAndResave := func(path string) portainer.OAuthSettings {
		t.Helper()
		r := httptest.NewRequest(http.MethodDelete, path, nil)
		r.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		teamsHandler.ServeHTTP(w, r)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		persisted, err := store.Settings().Settings()
		require.NoError(t, err)
		body, err := json.Marshal(map[string]portainer.OAuthSettings{"OAuthSettings": persisted.OAuthSettings})
		require.NoError(t, err)
		r = httptest.NewRequest(http.MethodPut, "/settings", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer test")
		w = httptest.NewRecorder()
		settingsHandler.ServeHTTP(w, r)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		return persisted.OAuthSettings
	}

	partial := deleteAndResave("/teams/2")
	require.True(t, partial.OAuthAutoMapTeamMemberships)
	require.Equal(t, portainer.TeamID(3), partial.DefaultTeamID)
	require.Equal(t, []portainer.OAuthClaimMapping{{ClaimValRegex: "engineering", Team: 1}}, partial.TeamMemberships.OAuthClaimMappings)
	memberships, err := store.TeamMembership().TeamMemberships()
	require.NoError(t, err)
	require.Equal(t, []portainer.TeamMembership{manual}, memberships)

	final := deleteAndResave("/teams/1")
	require.False(t, final.OAuthAutoMapTeamMemberships)
	require.Zero(t, final.DefaultTeamID)
	require.Empty(t, final.TeamMemberships.OAuthClaimMappings)
	require.True(t, final.OAuthAutoCreateUsers)
}

func TestTeamDeleteKeepsActiveDefaultUntilDeleted(t *testing.T) {
	_, store, teardown := datastore.MustNewTestStore(true, false)
	defer teardown()
	for _, name := range []string{"Engineering", "Default"} {
		require.NoError(t, store.Team().Create(&portainer.Team{Name: name}))
	}
	config := portainer.OAuthSettings{
		DefaultTeamID: 2, OAuthAutoCreateUsers: true,
		TeamMemberships: &portainer.OAuthTeamMemberships{OAuthClaimMappings: []portainer.OAuthClaimMapping{
			{ClaimValRegex: "engineering", Team: 1},
		}},
	}
	require.NoError(t, store.Settings().UpdateSettings(&portainer.Settings{OAuthSettings: config}))
	h := &Handler{DataStore: store}
	require.NoError(t, h.removeTeamFromOAuthSettings(1))
	persisted, err := store.Settings().Settings()
	require.NoError(t, err)
	require.Empty(t, persisted.OAuthSettings.TeamMemberships.OAuthClaimMappings)
	require.Equal(t, portainer.TeamID(2), persisted.OAuthSettings.DefaultTeamID)
	require.NoError(t, h.removeTeamFromOAuthSettings(2))
	persisted, err = store.Settings().Settings()
	require.NoError(t, err)
	require.Zero(t, persisted.OAuthSettings.DefaultTeamID)
}
