package auth

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/stretchr/testify/require"
)

type testOAuthProvider struct {
	user portainer.OAuthUser
	err  error
}

func (p *testOAuthProvider) Authenticate(string, *portainer.OAuthSettings) (*portainer.OAuthUser, error) {
	return &p.user, p.err
}

type testOAuthJWT struct {
	dataservices.JWTService
	token *portainer.TokenData
}

func (j *testOAuthJWT) GenerateToken(token *portainer.TokenData) (string, error) {
	j.token = token
	return "session", nil
}

func oauthLoginFixture(t *testing.T) (*Handler, *testOAuthProvider, *portainer.Settings) {
	t.Helper()
	_, store, teardown := datastore.MustNewTestStore(true, false)
	t.Cleanup(teardown)
	for _, name := range []string{"Engineering", "Support", "Default", "Manual"} {
		require.NoError(t, store.Team().Create(&portainer.Team{Name: name}))
	}
	provider := &testOAuthProvider{user: portainer.OAuthUser{Username: "alice"}}
	settings := &portainer.Settings{AuthenticationMethod: portainer.AuthenticationOAuth, OAuthSettings: portainer.OAuthSettings{
		AccessTokenURI: "https://provider.test/token", ResourceURI: "https://provider.test/me", UserIdentifier: "sub",
		OAuthAutoCreateUsers: true, DefaultTeamID: 3, OAuthAutoMapTeamMemberships: true,
		TeamMemberships: &portainer.OAuthTeamMemberships{OAuthClaimName: "groups", OAuthClaimMappings: []portainer.OAuthClaimMapping{
			{ClaimValRegex: "developers", Team: 1}, {ClaimValRegex: "dev.*", Team: 1}, {ClaimValRegex: "support", Team: 2},
		}},
	}}
	require.NoError(t, store.Settings().UpdateSettings(settings))
	return &Handler{DataStore: store, OAuthService: provider, JWTService: &testOAuthJWT{}}, provider, settings
}

func oauthRequest(h *Handler) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	// The client cannot provide groups or roles.
	r := httptest.NewRequest(http.MethodPost, "/auth/oauth/validate", strings.NewReader(`{"Code":"code","groups":["support"],"Role":1}`))
	httperror.LoggerHandler(h.validateOAuth).ServeHTTP(w, r)
	return w
}

func loginMemberships(t *testing.T, h *Handler) []portainer.TeamMembership {
	t.Helper()
	w := oauthRequest(h)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `{"jwt":"session"}`, w.Body.String())
	token := h.JWTService.(*testOAuthJWT).token
	require.Equal(t, portainer.StandardUserRole, token.Role)
	memberships, err := h.DataStore.TeamMembership().TeamMembershipsByUserID(token.ID)
	require.NoError(t, err)
	return memberships
}

func TestOAuthLoginReconcilesGrants(t *testing.T) {
	h, p, s := oauthLoginFixture(t)
	p.user.Groups = []string{"developers", "developers", "administrators"}
	first := loginMemberships(t, h)
	require.Len(t, first, 1)
	require.Equal(t, portainer.TeamID(1), first[0].TeamID)
	require.Equal(t, portainer.TeamMember, first[0].Role)
	require.NotNil(t, first[0].OAuthOrigin)
	require.Equal(t, first, loginMemberships(t, h))

	p.user.Groups = []string{"support"}
	second := loginMemberships(t, h)
	require.Len(t, second, 1)
	require.Equal(t, portainer.TeamID(2), second[0].TeamID)

	for _, groups := range [][]string{nil, {}, {"unknown"}, {"support", " "}} {
		p.user.Groups = groups
		require.Empty(t, loginMemberships(t, h))
	}
	p.user.Groups = []string{"support", "developers"}
	require.Len(t, loginMemberships(t, h), 2)
	s.OAuthSettings.TeamMemberships.OAuthClaimMappings = s.OAuthSettings.TeamMemberships.OAuthClaimMappings[:1]
	require.NoError(t, h.DataStore.Settings().UpdateSettings(s))
	require.Equal(t, portainer.TeamID(1), loginMemberships(t, h)[0].TeamID)
	s.OAuthSettings.OAuthAutoMapTeamMemberships = false
	require.NoError(t, h.DataStore.Settings().UpdateSettings(s))
	require.Empty(t, loginMemberships(t, h))
}

func TestOAuthLoginPreservesManualGrants(t *testing.T) {
	h, p, s := oauthLoginFixture(t)
	s.OAuthSettings.OAuthAutoCreateUsers = false
	require.NoError(t, h.DataStore.Settings().UpdateSettings(s))
	require.Equal(t, http.StatusForbidden, oauthRequest(h).Code)
	user := &portainer.User{Username: p.user.Username, Role: portainer.StandardUserRole}
	require.NoError(t, h.DataStore.User().Create(user))
	manual := []portainer.TeamMembership{
		{TeamID: 1, UserID: user.ID, Role: portainer.TeamMember},
		{TeamID: 4, UserID: user.ID, Role: portainer.TeamLeader},
	}
	for i := range manual {
		require.NoError(t, h.DataStore.TeamMembership().Create(&manual[i]))
	}
	p.user.Groups = []string{"developers", "support"}
	require.Len(t, loginMemberships(t, h), 3)
	p.user.Groups = nil
	require.ElementsMatch(t, manual, loginMemberships(t, h))

	p.user.Groups = []string{"support"}
	existing := loginMemberships(t, h)
	promoted := existing[2]
	promoted.Role = portainer.TeamLeader
	require.NoError(t, h.DataStore.TeamMembership().UpdateTeamMembership(promoted.ID, &promoted))
	p.user.Groups = nil
	promoted.OAuthOrigin = nil
	require.ElementsMatch(t, append(manual, promoted), loginMemberships(t, h))
}

func TestOAuthLoginDisabledPreservesDefaultOnCreation(t *testing.T) {
	h, p, s := oauthLoginFixture(t)
	s.OAuthSettings.OAuthAutoMapTeamMemberships = false
	require.NoError(t, h.DataStore.Settings().UpdateSettings(s))
	p.user.Groups = []string{"support"}
	initial := loginMemberships(t, h)
	require.Len(t, initial, 1)
	require.Equal(t, portainer.TeamID(3), initial[0].TeamID)
	require.Nil(t, initial[0].OAuthOrigin)
	require.Equal(t, initial, loginMemberships(t, h))
	s.OAuthSettings.OAuthAutoMapTeamMemberships = true
	require.NoError(t, h.DataStore.Settings().UpdateSettings(s))
	require.Len(t, loginMemberships(t, h), 2)
	p.user.Groups = nil
	require.Equal(t, initial, loginMemberships(t, h))
}

func TestOAuthLoginRejectsProviderErrorWithoutLeaking(t *testing.T) {
	h, p, _ := oauthLoginFixture(t)
	p.err = errors.New("provider-private-value")
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	w := oauthRequest(h)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.NotContains(t, w.Body.String()+logs.String(), p.err.Error())
	require.Nil(t, h.JWTService.(*testOAuthJWT).token)
}

type failingMembershipStore struct{ dataservices.DataStore }
type failingMemberships struct {
	dataservices.TeamMembershipService
}

func (s failingMembershipStore) TeamMembership() dataservices.TeamMembershipService {
	return failingMemberships{s.DataStore.TeamMembership()}
}
func (failingMemberships) DeleteTeamMembership(portainer.TeamMembershipID) error {
	return errors.New("write failed")
}

func TestOAuthLoginRevocationFailureDeniesSession(t *testing.T) {
	h, p, _ := oauthLoginFixture(t)
	p.user.Groups = []string{"support"}
	require.Len(t, loginMemberships(t, h), 1)
	p.user.Groups = nil
	h.DataStore = failingMembershipStore{h.DataStore}
	h.JWTService = &testOAuthJWT{}
	require.Equal(t, http.StatusInternalServerError, oauthRequest(h).Code)
	require.Nil(t, h.JWTService.(*testOAuthJWT).token)
}

func TestOAuthLoginPreservesReassignedMembership(t *testing.T) {
	h, p, _ := oauthLoginFixture(t)
	p.user.Groups = []string{"support"}
	membership := loginMemberships(t, h)[0]
	membership.TeamID = 4
	require.NoError(t, h.DataStore.TeamMembership().UpdateTeamMembership(membership.ID, &membership))
	p.user.Groups = nil
	membership.OAuthOrigin = nil
	require.Equal(t, []portainer.TeamMembership{membership}, loginMemberships(t, h))
}

func TestOAuthLoginSkipsDeletedTarget(t *testing.T) {
	h, p, _ := oauthLoginFixture(t)
	require.NoError(t, h.DataStore.Team().DeleteTeam(2))
	p.user.Groups = []string{"support"}
	require.Empty(t, loginMemberships(t, h))
}

func TestOAuthLoginRevokesGrantWhenTargetIsDeleted(t *testing.T) {
	h, p, _ := oauthLoginFixture(t)
	p.user.Groups = []string{"support"}
	initial := loginMemberships(t, h)
	require.Len(t, initial, 1)
	require.Equal(t, portainer.TeamID(2), initial[0].TeamID)
	require.NotNil(t, initial[0].OAuthOrigin)
	manual := portainer.TeamMembership{UserID: initial[0].UserID, TeamID: 1, Role: portainer.TeamMember}
	require.NoError(t, h.DataStore.TeamMembership().Create(&manual))

	// Bypass HTTP cleanup to simulate a stale mapping and grant in an older database.
	require.NoError(t, h.DataStore.Team().DeleteTeam(2))
	require.Equal(t, []portainer.TeamMembership{manual}, loginMemberships(t, h))
}
