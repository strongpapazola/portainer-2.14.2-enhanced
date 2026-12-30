package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"golang.org/x/oauth2"
)

// Service authenticates users against the configured OAuth provider.
type Service struct {
	transport http.RoundTripper
}

func NewService() *Service {
	return &Service{}
}

// Authenticate obtains the identity and groups from a single authenticated
// UserInfo request. Neither client-supplied claims nor token contents are trusted.
func (s *Service) Authenticate(code string, configuration *portainer.OAuthSettings) (*portainer.OAuthUser, error) {
	unescapedCode, err := url.QueryUnescape(code)
	if err != nil || unescapedCode == "" {
		return nil, errors.New("invalid OAuth code")
	}

	client := &http.Client{Timeout: 30 * time.Second, Transport: s.transport}
	if configuration.OAuthAutoMapTeamMemberships {
		if err := validateProvider(configuration); err != nil {
			return nil, err
		}
		// Only the configured endpoints may receive credentials or assert groups.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	token, err := buildConfig(configuration).Exchange(ctx, unescapedCode)
	if err != nil {
		// Provider errors can contain credentials, codes, URLs and response bodies.
		return nil, errors.New("OAuth token exchange failed")
	}

	req, err := http.NewRequest(http.MethodGet, configuration.ResourceURI, nil)
	if err != nil {
		return nil, errors.New("invalid OAuth resource URL")
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("OAuth UserInfo request failed")
	}
	defer resp.Body.Close()

	const maxUserInfoSize = 1 << 20
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("OAuth UserInfo request failed")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoSize+1))
	if err != nil || len(body) > maxUserInfoSize {
		return nil, errors.New("invalid OAuth UserInfo response")
	}

	return parseUserInfo(resp.Header.Get("Content-Type"), body, configuration)
}

func parseUserInfo(contentType string, body []byte, config *portainer.OAuthSettings) (*portainer.OAuthUser, error) {
	invalid := errors.New("invalid OAuth UserInfo response")
	content, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, invalid
	}

	user := &portainer.OAuthUser{}
	var claim string
	if config.OAuthAutoMapTeamMemberships && config.TeamMemberships != nil {
		claim = config.TeamMemberships.OAuthClaimName
	}
	if content == "application/x-www-form-urlencoded" || content == "text/plain" {
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, invalid
		}
		user.Username = values.Get(config.UserIdentifier)
		if claim != "" {
			user.Groups = values[claim]
		}
	} else {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return nil, invalid
		}
		name := fields[config.UserIdentifier]
		if err := json.Unmarshal(name, &user.Username); err != nil {
			var id int64
			if err := json.Unmarshal(name, &id); err != nil || id == 0 {
				return nil, invalid
			}
			user.Username = strconv.FormatInt(id, 10)
		}
		if claim != "" {
			var group string
			if err := json.Unmarshal(fields[claim], &group); err == nil {
				user.Groups = []string{group}
			} else if err := json.Unmarshal(fields[claim], &user.Groups); err != nil {
				// Unmarshal can partially populate a slice before reporting a bad element.
				user.Groups = nil
			}
		}
	}
	if strings.TrimSpace(user.Username) == "" {
		return nil, invalid
	}
	if !validGroups(user.Groups) {
		user.Groups = nil
	}
	return user, nil
}

func buildConfig(configuration *portainer.OAuthSettings) *oauth2.Config {
	endpoint := oauth2.Endpoint{
		AuthURL:  configuration.AuthorizationURI,
		TokenURL: configuration.AccessTokenURI,
	}

	return &oauth2.Config{
		ClientID:     configuration.ClientID,
		ClientSecret: configuration.ClientSecret,
		Endpoint:     endpoint,
		RedirectURL:  configuration.RedirectURI,
		Scopes:       []string{configuration.Scopes},
	}
}
