package auth

import (
	"errors"
	"net/http"

	"github.com/asaskevich/govalidator"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	portainer "github.com/portainer/portainer/api"
	httperrors "github.com/portainer/portainer/api/http/errors"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/oauth"
)

type oauthPayload struct {
	// Authorization code returned by the OAuth provider
	Code string
}

func (payload *oauthPayload) Validate(r *http.Request) error {
	if govalidator.IsNull(payload.Code) {
		return errors.New("Invalid OAuth authorization code")
	}
	return nil
}

// @id ValidateOAuth
// @summary Authenticate with OAuth
// @description **Access policy**: public
// @tags auth
// @accept json
// @produce json
// @param body body oauthPayload true "OAuth Credentials used for authentication"
// @success 200 {object} authenticateResponse "Success"
// @failure 400 "Invalid request"
// @failure 422 "Invalid Credentials"
// @failure 500 "Server error"
// @router /auth/oauth/validate [post]
func (handler *Handler) validateOAuth(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	security.AuditIdentity(r, 0, "", "OAuth")
	var payload oauthPayload
	err := request.DecodeAndValidateJSONPayload(r, &payload)
	if err != nil {
		return &httperror.HandlerError{StatusCode: http.StatusBadRequest, Message: "Invalid request payload", Err: err}
	}

	settings, err := handler.DataStore.Settings().Settings()
	if err != nil {
		return &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to retrieve settings from the database", Err: err}
	}

	if settings.AuthenticationMethod != portainer.AuthenticationOAuth {
		return &httperror.HandlerError{StatusCode: http.StatusForbidden, Message: "OAuth authentication is not enabled", Err: errors.New("OAuth authentication is not enabled")}
	}

	oauthUser, err := handler.OAuthService.Authenticate(payload.Code, &settings.OAuthSettings)
	if err != nil || oauthUser == nil || oauthUser.Username == "" {
		return &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to authenticate through OAuth", Err: httperrors.ErrUnauthorized}
	}

	desired, err := oauth.MappedTeams(&settings.OAuthSettings, oauthUser.Groups)
	if err != nil {
		return &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Invalid OAuth mapping configuration", Err: httperrors.ErrUnauthorized}
	}

	user, provisionErr := handler.provisionOAuthUser(oauthUser.Username, &settings.OAuthSettings, desired)
	if provisionErr != nil {
		return provisionErr
	}

	security.AuditIdentity(r, user.ID, user.Username, "OAuth")
	return handler.writeToken(w, user, false)
}

func (handler *Handler) provisionOAuthUser(username string, settings *portainer.OAuthSettings, desired map[portainer.TeamID]bool) (*portainer.User, *httperror.HandlerError) {
	// Serialize provisioning and reconciliation. The store has no unique constraint
	// on usernames or (user, team) pairs. Provider requests run outside the lock.
	handler.oauthMu.Lock()
	defer handler.oauthMu.Unlock()
	user, err := handler.DataStore.User().UserByUsername(username)
	if err != nil && !handler.DataStore.IsErrObjectNotFound(err) {
		return nil, &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to retrieve a user with the specified username from the database", Err: err}
	}

	if user == nil && !settings.OAuthAutoCreateUsers {
		return nil, &httperror.HandlerError{StatusCode: http.StatusForbidden, Message: "Account not created beforehand in Portainer and automatic user provisioning not enabled", Err: httperrors.ErrUnauthorized}
	}

	if user == nil {
		user = &portainer.User{
			Username: username,
			Role:     portainer.StandardUserRole,
		}

		err = handler.DataStore.User().Create(user)
		if err != nil {
			return nil, &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to persist user inside the database", Err: err}
		}

		if !settings.OAuthAutoMapTeamMemberships && settings.DefaultTeamID != 0 {
			membership := &portainer.TeamMembership{
				UserID: user.ID,
				TeamID: settings.DefaultTeamID,
				Role:   portainer.TeamMember,
			}

			err = handler.DataStore.TeamMembership().Create(membership)
			if err != nil {
				return nil, &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to persist team membership inside the database", Err: err}
			}
		}
	}

	// Disabling mapping revokes previous OAuth grants on the next login too.
	if err := handler.syncOAuthTeamMemberships(user.ID, desired); err != nil {
		return nil, &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to synchronize OAuth team memberships", Err: err}
	}
	return user, nil
}

// syncOAuthTeamMemberships revokes only grants made by this mapper. Legacy,
// default and manually assigned memberships have no OAuth origin.
func (handler *Handler) syncOAuthTeamMemberships(userID portainer.UserID, desired map[portainer.TeamID]bool) error {
	// A deleted target must no longer match even if the user's groups are unchanged.
	for teamID := range desired {
		if _, err := handler.DataStore.Team().Team(teamID); err != nil {
			if handler.DataStore.IsErrObjectNotFound(err) {
				delete(desired, teamID)
				continue
			}
			return err
		}
	}

	store := handler.DataStore.TeamMembership()
	memberships, err := store.TeamMembershipsByUserID(userID)
	if err != nil {
		return err
	}

	changed := false
	defer func() {
		if changed && handler.KubernetesTokenCacheManager != nil {
			handler.KubernetesTokenCacheManager.RemoveUserFromCache(int(userID))
		}
	}()

	for _, membership := range memberships {
		origin := membership.OAuthOrigin
		if origin != nil && (origin.UserID != userID || origin.TeamID != membership.TeamID || membership.Role != portainer.TeamMember) {
			// A manual reassignment or promotion takes ownership of the grant.
			membership.OAuthOrigin = nil
			if err := store.UpdateTeamMembership(membership.ID, &membership); err != nil {
				return err
			}
		}

		if membership.OAuthOrigin != nil && !desired[membership.TeamID] {
			if err := store.DeleteTeamMembership(membership.ID); err != nil {
				return err
			}
			changed = true
		}
		delete(desired, membership.TeamID)
	}

	for teamID := range desired {
		membership := &portainer.TeamMembership{
			UserID: userID,
			TeamID: teamID,
			Role:   portainer.TeamMember,
			OAuthOrigin: &portainer.OAuthMembershipOrigin{
				UserID: userID,
				TeamID: teamID,
			},
		}
		if err := store.Create(membership); err != nil {
			return err
		}
		changed = true
	}
	return nil
}
