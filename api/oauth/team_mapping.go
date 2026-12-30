package oauth

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	portainer "github.com/portainer/portainer/api"
)

func validateProvider(settings *portainer.OAuthSettings) error {
	for _, endpoint := range []string{settings.AccessTokenURI, settings.ResourceURI} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return errors.New("OAuth team mapping requires HTTPS token and resource URLs without embedded credentials or fragments")
		}
	}
	if settings.TeamMemberships == nil {
		return errors.New("OAuth team mapping requires claim settings")
	}
	if strings.TrimSpace(settings.UserIdentifier) == "" {
		return errors.New("OAuth team mapping requires a user identifier")
	}
	return nil
}

func validGroups(groups []string) bool {
	if len(groups) > 1024 {
		return false
	}
	for _, group := range groups {
		if len(group) > 512 || strings.TrimSpace(group) == "" || strings.IndexFunc(group, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

// MappedTeams validates every configured rule, even when no groups were returned.
// Invalid or missing group claims are treated as an empty set of grants.
func MappedTeams(settings *portainer.OAuthSettings, groups []string) (map[portainer.TeamID]bool, error) {
	teams := make(map[portainer.TeamID]bool)
	if !settings.OAuthAutoMapTeamMemberships {
		return teams, nil
	}
	if err := validateProvider(settings); err != nil {
		return nil, err
	}

	claim := settings.TeamMemberships.OAuthClaimName
	if claim == "" || claim != strings.TrimSpace(claim) || len(claim) > 256 || strings.IndexFunc(claim, unicode.IsControl) >= 0 || claim == settings.UserIdentifier {
		return nil, errors.New("invalid OAuth group claim name")
	}
	mappings := settings.TeamMemberships.OAuthClaimMappings
	if len(mappings) == 0 || len(mappings) > 100 {
		return nil, errors.New("configure between 1 and 100 OAuth team mappings")
	}

	if !validGroups(groups) {
		groups = nil
	}
	for _, mapping := range mappings {
		pattern := mapping.ClaimValRegex
		if mapping.Team <= 0 || strings.TrimSpace(pattern) == "" || len(pattern) > 256 {
			return nil, errors.New("invalid OAuth team or group pattern")
		}
		// Full matches prevent a group such as non-admins from matching admins.
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, errors.New("invalid OAuth group regular expression")
		}
		re.Longest()
		for _, group := range groups {
			if match := re.FindStringIndex(group); match != nil && match[0] == 0 && match[1] == len(group) {
				teams[mapping.Team] = true
				break
			}
		}
	}
	return teams, nil
}
