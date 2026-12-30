package roles

import (
	"net/http"
	"sync"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
)

// Handler is the HTTP handler used to handle role operations.
type Handler struct {
	*mux.Router
	DataStore dataservices.DataStore
	write     sync.Mutex
}

// NewHandler creates a handler to manage role operations.
func NewHandler(bouncer *security.RequestBouncer) *Handler {
	h := &Handler{
		Router: mux.NewRouter(),
	}
	h.Handle("/roles",
		bouncer.AdminAccess(httperror.LoggerHandler(h.roleList))).Methods(http.MethodGet)

	h.Handle("/roles", bouncer.AdminAccess(httperror.LoggerHandler(h.writeRole))).Methods(http.MethodPost)
	h.Handle("/roles/{id:[0-9]+}", bouncer.AdminAccess(httperror.LoggerHandler(h.writeRole))).Methods(http.MethodPut, http.MethodDelete)
	return h
}
