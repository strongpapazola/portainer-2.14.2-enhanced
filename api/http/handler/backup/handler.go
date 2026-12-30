package backup

import (
	"context"
	"net/http"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/adminmonitor"
	operations "github.com/portainer/portainer/api/backup"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/http/middlewares"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security"
)

// Handler is an http handler responsible for backup and restore portainer state
type Handler struct {
	*mux.Router
	bouncer         *security.RequestBouncer
	dataStore       dataservices.DataStore
	gate            *offlinegate.OfflineGate
	filestorePath   string
	shutdownTrigger context.CancelFunc
	adminMonitor    *adminmonitor.Monitor
	s3              *s3Manager
}

// NewHandler creates an new instance of backup handler
func NewHandler(
	bouncer *security.RequestBouncer,
	dataStore dataservices.DataStore,
	gate *offlinegate.OfflineGate,
	filestorePath string,
	shutdownTrigger context.CancelFunc,
	adminMonitor *adminmonitor.Monitor,
	demoService *demo.Service,

) *Handler {

	h := &Handler{
		Router:          mux.NewRouter(),
		bouncer:         bouncer,
		dataStore:       dataStore,
		gate:            gate,
		filestorePath:   filestorePath,
		shutdownTrigger: shutdownTrigger,
		adminMonitor:    adminMonitor,
	}

	if !demoService.IsDemo() {
		uploader := &operations.S3{DataDir: filestorePath, Store: dataStore, Gate: gate}
		h.s3 = newS3Manager(filestorePath, uploader.Configured, func(ctx context.Context) error {
			if initialized, err := systemWasInitialized(dataStore); err != nil || !initialized {
				return operations.ErrS3Archive
			}
			return uploader.Run(ctx)
		})
	}

	demoRestrictedRouter := h.NewRoute().Subrouter()
	demoRestrictedRouter.Use(middlewares.RestrictDemoEnv(demoService.IsDemo))

	demoRestrictedRouter.Handle("/backup", bouncer.AdminAccess(httperror.LoggerHandler(h.backup))).Methods(http.MethodPost)
	demoRestrictedRouter.Handle("/backup/s3/settings", bouncer.AdminAccess(httperror.LoggerHandler(h.s3Status))).Methods(http.MethodGet)
	demoRestrictedRouter.Handle("/backup/s3/settings", bouncer.AdminAccess(httperror.LoggerHandler(h.s3Settings))).Methods(http.MethodPost)
	demoRestrictedRouter.Handle("/backup/s3/status", bouncer.AdminAccess(httperror.LoggerHandler(h.s3Status))).Methods(http.MethodGet)
	demoRestrictedRouter.Handle("/backup/s3/execute", bouncer.AdminAccess(httperror.LoggerHandler(h.s3Execute))).Methods(http.MethodPost)
	demoRestrictedRouter.Handle("/restore", bouncer.PublicAccess(httperror.LoggerHandler(h.restore))).Methods(http.MethodPost)

	return h
}

func systemWasInitialized(dataStore dataservices.DataStore) (bool, error) {
	users, err := dataStore.User().UsersByRole(portainer.AdministratorRole)
	if err != nil {
		return false, err
	}
	return len(users) > 0, nil
}
