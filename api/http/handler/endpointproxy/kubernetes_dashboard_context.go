package endpointproxy

import (
	"net/http"

	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
)

type dashboardEnvironment struct {
	ID               portainer.EndpointID `json:"Id"`
	Name             string
	Type             portainer.EndpointType
	URL              string
	GroupID          portainer.EndpointGroupID `json:"GroupId"`
	PublicURL        string
	Status           portainer.EndpointStatus
	EdgeAssociated   bool
	Kubernetes       dashboardKubernetes
	SecuritySettings portainer.EndpointSecuritySettings
}

type dashboardKubernetes struct {
	Configuration portainer.KubernetesConfiguration
}

type dashboardContext struct {
	Endpoint     dashboardEnvironment `json:"endpoint"`
	User         dashboardUser        `json:"user"`
	UserTheme    string               `json:"userTheme"`
	ShowUsers    bool                 `json:"showUsers"`
	IsTeamLeader bool                 `json:"isTeamLeader"`
	Status       dashboardStatus      `json:"status"`
	Settings     dashboardSettings    `json:"settings"`
}

type dashboardUser struct {
	ID                     portainer.UserID `json:"Id"`
	Username               string
	Role                   portainer.UserRole
	EndpointAuthorizations portainer.EndpointAuthorizations
}

type dashboardStatus struct {
	*portainer.Status
	DemoEnvironment demo.EnvironmentDetails
}

type dashboardSettings struct {
	LogoURL                   string
	EnableTelemetry           bool
	EnableEdgeComputeFeatures bool
}

func (handler *Handler) dashboardContext(r *http.Request, endpoint *portainer.Endpoint) (*dashboardContext, *httperror.HandlerError) {
	requestContext, err := security.RetrieveRestrictedRequestContext(r)
	if err != nil {
		return nil, &httperror.HandlerError{http.StatusForbidden, "Permission denied to access environment", err}
	}
	user, err := handler.DataStore.User().User(requestContext.UserID)
	if handler.DataStore.IsErrObjectNotFound(err) {
		return nil, &httperror.HandlerError{http.StatusUnauthorized, "User no longer exists", nil}
	}
	if err != nil {
		return nil, &httperror.HandlerError{http.StatusInternalServerError, "Unable to read user preferences", err}
	}
	settings, err := handler.DataStore.Settings().Settings()
	if err != nil {
		return nil, &httperror.HandlerError{http.StatusInternalServerError, "Unable to read application settings", err}
	}
	teamSync := settings.AuthenticationMethod == portainer.AuthenticationLDAP &&
		len(settings.LDAPSettings.GroupSearchSettings) > 0 && settings.LDAPSettings.GroupSearchSettings[0].GroupBaseDN != ""
	authorizations := portainer.EndpointAuthorizations{}
	if roleID := security.EnvironmentRole(r.Context(), endpoint.ID); roleID != 0 {
		for _, role := range authorization.Roles() {
			if role.ID == roleID {
				authorizations[endpoint.ID] = role.Authorizations
			}
		}
	}

	return &dashboardContext{
		Endpoint: dashboardEnvironment{
			ID: endpoint.ID, Name: endpoint.Name, Type: endpoint.Type, URL: endpoint.URL,
			GroupID: endpoint.GroupID, PublicURL: endpoint.PublicURL, Status: endpoint.Status, EdgeAssociated: endpoint.EdgeID != "",
			Kubernetes: dashboardKubernetes{Configuration: endpoint.Kubernetes.Configuration}, SecuritySettings: endpoint.SecuritySettings,
		},
		User:         dashboardUser{ID: user.ID, Username: user.Username, Role: user.Role, EndpointAuthorizations: authorizations},
		UserTheme:    user.UserTheme,
		ShowUsers:    requestContext.IsAdmin || (requestContext.IsTeamLeader && !teamSync),
		IsTeamLeader: requestContext.IsTeamLeader,
		Status:       dashboardStatus{Status: handler.Status, DemoEnvironment: handler.DemoService.Details()},
		Settings: dashboardSettings{
			LogoURL: settings.LogoURL, EnableTelemetry: settings.EnableTelemetry, EnableEdgeComputeFeatures: settings.EnableEdgeComputeFeatures,
		},
	}, nil
}
