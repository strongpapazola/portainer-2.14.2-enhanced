package endpointproxy

import (
	"errors"
	"fmt"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	portainer "github.com/portainer/portainer/api"
	"strings"

	"github.com/portainer/libhttp/response"
	"github.com/portainer/portainer/api/http/security"
	v1 "k8s.io/api/core/v1"
	"net/http"
	"net/http/httputil"
)

func (handler *Handler) authorizedKubernetesEndpoint(r *http.Request) (*portainer.Endpoint, *httperror.HandlerError) {
	endpointID, err := request.RetrieveNumericRouteVariableValue(r, "id")
	if err != nil {
		return nil, &httperror.HandlerError{http.StatusBadRequest, "Invalid environment identifier route variable", err}
	}

	endpoint, err := handler.DataStore.Endpoint().Endpoint(portainer.EndpointID(endpointID))
	if handler.DataStore.IsErrObjectNotFound(err) {
		return nil, &httperror.HandlerError{http.StatusNotFound, "Unable to find an environment with the specified identifier inside the database", err}
	} else if err != nil {
		return nil, &httperror.HandlerError{http.StatusInternalServerError, "Unable to find an environment with the specified identifier inside the database", err}
	}

	err = handler.requestBouncer.AuthorizedEndpointOperation(r, endpoint)
	if err != nil {
		return nil, &httperror.HandlerError{http.StatusForbidden, "Permission denied to access environment", err}
	}

	return endpoint, nil
}

func (handler *Handler) kubernetesProxy(endpoint *portainer.Endpoint) (http.Handler, *httperror.HandlerError) {
	var err error
	if endpoint.Type == portainer.EdgeAgentOnKubernetesEnvironment {
		if endpoint.EdgeID == "" {
			return nil, &httperror.HandlerError{http.StatusInternalServerError, "No Edge agent registered with the environment", errors.New("No agent available")}
		}

		_, err := handler.ReverseTunnelService.GetActiveTunnel(endpoint)
		if err != nil {
			return nil, &httperror.HandlerError{http.StatusInternalServerError, "Unable to get the active tunnel", err}
		}
	}

	var proxy http.Handler
	proxy = handler.ProxyManager.GetEndpointProxy(endpoint)
	if proxy == nil {
		proxy, err = handler.ProxyManager.CreateAndRegisterEndpointProxy(endpoint)
		if err != nil {
			return nil, &httperror.HandlerError{http.StatusInternalServerError, "Unable to create proxy", err}
		}
	}

	return proxy, nil
}

func (handler *Handler) proxyRequestsToKubernetesAPI(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	endpoint, handlerErr := handler.authorizedKubernetesEndpoint(r)
	if handlerErr != nil {
		return handlerErr
	}
	proxy, handlerErr := handler.kubernetesProxy(endpoint)
	if handlerErr != nil {
		return handlerErr
	}
	endpointID := endpoint.ID
	if security.EnvironmentRole(r.Context(), endpointID) != 0 && strings.TrimSuffix(r.URL.Path, "/") == fmt.Sprintf("/%d/kubernetes/api/v1/namespaces", endpointID) {
		upstream, ok := proxy.(*httputil.ReverseProxy)
		if !ok {
			return httperror.InternalServerError("Invalid Kubernetes proxy", nil)
		}
		remaining := int64(maxOverviewBytes)
		reader := kubeOverviewReader{proxy: upstream, remaining: &remaining}
		if endpoint.Type != portainer.KubernetesLocalEnvironment {
			reader.prefix = "/kubernetes"
		}
		var list v1.NamespaceList
		if _, err := reader.get(r.Context(), "/api/v1/namespaces?"+r.URL.RawQuery, kubeJSON, &list); err != nil {
			return overviewError(err)
		}
		visible := make([]v1.Namespace, 0, len(list.Items))
		for _, ns := range list.Items {
			if security.NamespaceVisible(r.Context(), ns.Name) {
				visible = append(visible, ns)
			}
		}
		list.Items = visible
		list.RemainingItemCount = nil
		w.Header().Set("Cache-Control", "no-store")
		return response.JSON(w, list)
	}
	//  For KubernetesLocalEnvironment
	requestPrefix := fmt.Sprintf("/%d/kubernetes", endpointID)

	if endpoint.Type == portainer.AgentOnKubernetesEnvironment || endpoint.Type == portainer.EdgeAgentOnKubernetesEnvironment {
		requestPrefix = fmt.Sprintf("/%d", endpointID)

		agentPrefix := fmt.Sprintf("/%d/agent/kubernetes", endpointID)
		if strings.HasPrefix(r.URL.Path, agentPrefix) {
			requestPrefix = agentPrefix
		}
	}

	http.StripPrefix(requestPrefix, proxy).ServeHTTP(w, r)
	return nil
}
