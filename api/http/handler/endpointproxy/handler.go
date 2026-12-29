package endpointproxy

import (
	"net/http"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/http/proxy"
	"github.com/portainer/portainer/api/http/security"
)

// Handler is the HTTP handler used to proxy requests to external APIs.
type Handler struct {
	*mux.Router
	DataStore            dataservices.DataStore
	requestBouncer       *security.RequestBouncer
	ProxyManager         *proxy.Manager
	ReverseTunnelService portainer.ReverseTunnelService
	Status               *portainer.Status
	DemoService          *demo.Service
	PageAPI              http.Handler
	overviewSlots        chan struct{}
}

// NewHandler creates a handler to proxy requests to external APIs.
func NewHandler(bouncer *security.RequestBouncer) *Handler {
	h := &Handler{
		Router:         mux.NewRouter(),
		requestBouncer: bouncer,
		overviewSlots:  make(chan struct{}, 4),
	}
	h.PathPrefix("/{id}/azure").Handler(
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.proxyRequestsToAzureAPI)))
	h.PathPrefix("/{id}/docker").Handler(
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.proxyRequestsToDockerAPI)))
	h.Handle("/{id}/kubernetes/portainer/page",
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.kubernetesPage))).Methods(http.MethodGet)
	h.Handle("/{id}/kubernetes/portainer/dashboard",
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.kubernetesDashboard))).Methods(http.MethodGet)
	h.Handle("/{id}/kubernetes/portainer/applications",
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.kubernetesApplications))).Methods(http.MethodGet)
	h.PathPrefix("/{id}/kubernetes").Handler(
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.proxyRequestsToKubernetesAPI)))
	h.PathPrefix("/{id}/agent/docker").Handler(
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.proxyRequestsToDockerAPI)))
	h.PathPrefix("/{id}/agent/kubernetes").Handler(
		bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.proxyRequestsToKubernetesAPI)))
	return h
}
