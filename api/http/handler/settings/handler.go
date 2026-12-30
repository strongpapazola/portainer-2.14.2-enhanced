package settings

import (
	"net/http"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/http/security"
)

type settingsResponse struct {
	portainer.Settings
	AgentSecretConfigured bool
}

func generateSettingsResponse(settings portainer.Settings) settingsResponse {
	agentSecretConfigured := settings.AgentSecret != ""
	settings.LDAPSettings.Password = ""
	settings.OAuthSettings.ClientSecret = ""
	settings.OAuthSettings.KubeSecretKey = nil
	settings.AgentSecret = ""
	settings.FDOConfiguration.OwnerPassword = ""
	settings.OpenAMTConfiguration.MPSPassword = ""
	settings.OpenAMTConfiguration.MPSToken = ""
	settings.OpenAMTConfiguration.CertFileContent = ""
	settings.OpenAMTConfiguration.CertFilePassword = ""

	return settingsResponse{Settings: settings, AgentSecretConfigured: agentSecretConfigured}
}

// Handler is the HTTP handler used to handle settings operations.
type Handler struct {
	*mux.Router
	DataStore       dataservices.DataStore
	FileService     portainer.FileService
	JWTService      dataservices.JWTService
	LDAPService     portainer.LDAPService
	SnapshotService portainer.SnapshotService
	demoService     *demo.Service
}

// NewHandler creates a handler to manage settings operations.
func NewHandler(bouncer *security.RequestBouncer, demoService *demo.Service) *Handler {
	h := &Handler{
		Router:      mux.NewRouter(),
		demoService: demoService,
	}
	h.Handle("/settings",
		bouncer.AdminAccess(httperror.LoggerHandler(h.settingsInspect))).Methods(http.MethodGet)
	h.Handle("/settings",
		bouncer.AdminAccess(httperror.LoggerHandler(h.settingsUpdate))).Methods(http.MethodPut)
	h.Handle("/settings/public",
		bouncer.PublicAccess(httperror.LoggerHandler(h.settingsPublic))).Methods(http.MethodGet)

	return h
}
