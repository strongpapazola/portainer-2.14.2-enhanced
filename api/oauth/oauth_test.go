package oauth

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/stretchr/testify/require"
)

func mappingSettings() *portainer.OAuthSettings {
	return &portainer.OAuthSettings{
		UserIdentifier: "sub", AccessTokenURI: "https://provider.test/token", ResourceURI: "https://provider.test/me",
		OAuthAutoMapTeamMemberships: true,
		TeamMemberships: &portainer.OAuthTeamMemberships{OAuthClaimName: "groups", OAuthClaimMappings: []portainer.OAuthClaimMapping{
			{ClaimValRegex: "ops|ops-east", Team: 3}, {ClaimValRegex: "ops-.*", Team: 5}, {ClaimValRegex: "ops-east", Team: 3},
		}},
	}
}

func TestUserInfoGroups(t *testing.T) {
	config := mappingSettings()
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"missing", `{"sub":"a"}`, nil},
		{"empty", `{"sub":"a","groups":[]}`, []string{}},
		{"null", `{"sub":"a","groups":null}`, nil},
		{"number", `{"sub":"a","groups":3}`, nil},
		{"object", `{"sub":"a","groups":{"ops":true}}`, nil},
		{"mixed", `{"sub":"a","groups":["ops",3]}`, nil},
		{"null element", `{"sub":"a","groups":["ops",null]}`, nil},
		{"empty element", `{"sub":"a","groups":["ops","  "]}`, nil},
		{"single", `{"sub":"a","groups":"ops"}`, []string{"ops"}},
		{"list", `{"sub":"a","groups":["dev","ops"]}`, []string{"dev", "ops"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, err := parseUserInfo("application/json", []byte(tc.body), config)
			require.NoError(t, err)
			require.Equal(t, "a", user.Username)
			require.Equal(t, tc.want, user.Groups)
		})
	}
	user, err := parseUserInfo("application/x-www-form-urlencoded", []byte("sub=alice&groups=ops&groups=dev"), config)
	require.NoError(t, err)
	require.Equal(t, []string{"ops", "dev"}, user.Groups)
	config.OAuthAutoMapTeamMemberships = false
	config.TeamMemberships = nil
	user, err = parseUserInfo("application/json", []byte(`{"sub":9007199254740993,"groups":"ops"}`), config)
	require.NoError(t, err)
	require.Equal(t, "9007199254740993", user.Username)
	require.Nil(t, user.Groups)
	_, err = parseUserInfo("application/json", []byte(`{"groups":["ops"]}`), config)
	require.Error(t, err)
}

func TestMappedTeams(t *testing.T) {
	config := mappingSettings()
	teams, err := MappedTeams(config, []string{"ops-east", "ops-east"})
	require.NoError(t, err)
	require.Equal(t, map[portainer.TeamID]bool{3: true, 5: true}, teams)
	for _, groups := range [][]string{nil, {"non-ops"}, {"ops", "bad\nname"}, {"ops", strings.Repeat("x", 513)}, make([]string, 1025)} {
		teams, err := MappedTeams(config, groups)
		require.NoError(t, err)
		require.Empty(t, teams)
	}
	config.OAuthAutoMapTeamMemberships = false
	teams, err = MappedTeams(config, []string{"ops"})
	require.NoError(t, err)
	require.Empty(t, teams)
}

func TestMappingValidation(t *testing.T) {
	for name, invalid := range map[string]func(*portainer.OAuthSettings){
		"unset mappings": func(s *portainer.OAuthSettings) { s.TeamMemberships = nil },
		"blank claim":    func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimName = " " },
		"same claim":     func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimName = "sub" },
		"no mappings":    func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimMappings = nil },
		"too many": func(s *portainer.OAuthSettings) {
			s.TeamMemberships.OAuthClaimMappings = make([]portainer.OAuthClaimMapping, 101)
		},
		"invalid team":  func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimMappings[0].Team = -1 },
		"blank regex":   func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimMappings[0].ClaimValRegex = " " },
		"invalid regex": func(s *portainer.OAuthSettings) { s.TeamMemberships.OAuthClaimMappings[0].ClaimValRegex = "[" },
		"oversize regex": func(s *portainer.OAuthSettings) {
			s.TeamMemberships.OAuthClaimMappings[0].ClaimValRegex = strings.Repeat("x", 257)
		},
		"insecure UserInfo": func(s *portainer.OAuthSettings) { s.ResourceURI = "http://provider.test/me" },
		"insecure token":    func(s *portainer.OAuthSettings) { s.AccessTokenURI = "http://provider.test/token" },
	} {
		t.Run(name, func(t *testing.T) {
			config := mappingSettings()
			invalid(config)
			_, err := MappedTeams(config, nil)
			require.Error(t, err)
		})
	}
}

func TestAuthenticateOnlyUsesAuthenticatedUserInfo(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"fake-bearer","groups":["ops"],"token_type":"Bearer"}`)
		case "/me":
			if r.Header.Get("Authorization") != "Bearer fake-bearer" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"sub":"alice","groups":["dev"]}`)
		case "/redirect":
			http.Redirect(w, r, "/me", http.StatusTemporaryRedirect)
		default:
			http.Error(w, "private-provider-value", http.StatusForbidden)
		}
	}))
	defer server.Close()
	s := &Service{transport: server.Client().Transport}
	config := mappingSettings()
	config.AccessTokenURI = server.URL + "/token"
	config.ResourceURI = server.URL + "/me"
	user, err := s.Authenticate("dummy-code", config)
	require.NoError(t, err)
	require.Equal(t, &portainer.OAuthUser{Username: "alice", Groups: []string{"dev"}}, user)

	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	for _, path := range []string{"/redirect", "/denied"} {
		config.ResourceURI = server.URL + path
		_, err = s.Authenticate("dummy-code", config)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-provider-value")
	}
	config.AccessTokenURI = server.URL + "/failure"
	_, err = s.Authenticate("dummy-code", config)
	require.Error(t, err)
	require.NotContains(t, err.Error()+logs.String(), "private-provider-value")
	require.NotContains(t, logs.String(), "fake-bearer")
}
