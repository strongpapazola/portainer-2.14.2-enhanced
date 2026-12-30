package teams

import (
	"net/http"

	"github.com/pkg/errors"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
)

// @id TeamDelete
// @summary Remove a team
// @description Remove a team.
// @description **Access policy**: administrator
// @tags teams
// @security ApiKeyAuth
// @security jwt
// @param id path string true "Team Id"
// @success 204 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 404 "Team not found"
// @failure 500 "Server error"
// @router /teams/{id} [delete]
func (handler *Handler) teamDelete(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	teamID, err := request.RetrieveNumericRouteVariableValue(r, "id")
	if err != nil {
		return &httperror.HandlerError{http.StatusBadRequest, "Invalid team identifier route variable", err}
	}

	_, err = handler.DataStore.Team().Team(portainer.TeamID(teamID))
	if handler.DataStore.IsErrObjectNotFound(err) {
		return &httperror.HandlerError{http.StatusNotFound, "Unable to find a team with the specified identifier inside the database", err}
	} else if err != nil {
		return &httperror.HandlerError{http.StatusInternalServerError, "Unable to find a team with the specified identifier inside the database", err}
	}

	err = handler.DataStore.Team().DeleteTeam(portainer.TeamID(teamID))
	if err != nil {
		return &httperror.HandlerError{http.StatusInternalServerError, "Unable to delete the team from the database", err}
	}

	err = handler.DataStore.TeamMembership().DeleteTeamMembershipByTeamID(portainer.TeamID(teamID))
	if err != nil {
		return &httperror.HandlerError{http.StatusInternalServerError, "Unable to delete associated team memberships from the database", err}
	}

	err = handler.removeTeamFromOAuthSettings(portainer.TeamID(teamID))
	if err != nil {
		return &httperror.HandlerError{http.StatusInternalServerError, "Unable to remove the team from OAuth settings", err}
	}

	return response.Empty(w)
}

func (handler *Handler) removeTeamFromOAuthSettings(teamID portainer.TeamID) error {
	settings, err := handler.DataStore.Settings().Settings()
	if err != nil {
		return errors.Wrap(err, "failed to fetch settings")
	}

	config := &settings.OAuthSettings
	changed := config.DefaultTeamID == teamID
	if changed {
		config.DefaultTeamID = 0
	}

	if config.TeamMemberships != nil {
		mappings := config.TeamMemberships.OAuthClaimMappings
		remaining := mappings[:0]
		for _, mapping := range mappings {
			if mapping.Team != teamID {
				remaining = append(remaining, mapping)
			}
		}
		if len(remaining) != len(mappings) {
			config.TeamMemberships.OAuthClaimMappings = remaining
			changed = true

			// Mapping requires a rule. Disabling it must not activate a dormant default.
			if config.OAuthAutoMapTeamMemberships && len(remaining) == 0 {
				config.OAuthAutoMapTeamMemberships = false
				config.DefaultTeamID = 0
			}
		}
	}

	if !changed {
		return nil
	}

	err = handler.DataStore.Settings().UpdateSettings(settings)
	return errors.Wrap(err, "failed to update settings")
}
