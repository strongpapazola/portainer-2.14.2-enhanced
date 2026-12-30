package kubernetes

import (
	"encoding/json"
	"io"
	"net/http"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/middlewares"

	"github.com/portainer/portainer/api/internal/authorization"
	"k8s.io/apimachinery/pkg/util/validation"
)

func (h *Handler) namespaceAccess(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	endpoint, err := middlewares.FetchEndpoint(r)
	if err != nil {
		return httperror.NewError(http.StatusNotFound, "Unable to find environment", err)
	}
	ns, err := request.RetrieveRouteVariableValue(r, "namespace")
	if err != nil || len(validation.IsDNS1123Label(ns)) != 0 || ns == "portainer" {
		return httperror.NewError(http.StatusBadRequest, "Invalid or reserved namespace", err)
	}
	client, err := h.kubernetesClientFactory.GetKubeClient(endpoint)
	if err != nil {
		return httperror.InternalServerError("Unable to create Kubernetes client", err)
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		policies, err := client.GetNamespaceAccessPolicies()
		if err != nil {
			return httperror.InternalServerError("Unable to read namespace access policies", err)
		}
		return response.JSON(w, policies[ns])
	}
	var policy portainer.K8sNamespaceAccessPolicy
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policy); err != nil || dec.Decode(new(interface{})) != io.EOF || policy.UserAccessPolicies == nil || policy.TeamAccessPolicies == nil {
		return httperror.NewError(http.StatusBadRequest, "Both user and team policy maps are required", err)
	}
	catalog, err := authorization.LoadCatalog(h.dataStore)
	if err != nil {
		return httperror.InternalServerError("Unable to load roles", err)
	}
	if err = catalog.ValidateRoles(policy.UserAccessPolicies, policy.TeamAccessPolicies); err != nil {
		return httperror.NewError(http.StatusBadRequest, "Unknown role", err)
	}
	group, err := h.dataStore.EndpointGroup().EndpointGroup(endpoint.GroupID)
	if err != nil {
		return httperror.InternalServerError("Cannot load environment group", err)
	}
	for uid, p := range policy.UserAccessPolicies {
		memberships, err := h.dataStore.TeamMembership().TeamMembershipsByUserID(uid)
		if err != nil {
			return httperror.InternalServerError("Cannot load memberships", err)
		}
		if _, err = h.dataStore.User().User(uid); err != nil || uid <= 0 || p.RoleID == authorization.EnvironmentAdmin || catalog.Resolve(endpoint, group, uid, memberships).ID == 0 {
			return httperror.NewError(http.StatusBadRequest, "Invalid user or namespace role", err)
		}
	}
	for tid, p := range policy.TeamAccessPolicies {
		if _, err = h.dataStore.Team().Team(tid); err != nil || tid <= 0 || p.RoleID == authorization.EnvironmentAdmin || catalog.Resolve(endpoint, group, 0, []portainer.TeamMembership{{TeamID: tid}}).ID == 0 {
			return httperror.NewError(http.StatusBadRequest, "Invalid team or namespace role", err)
		}
	}
	if err = client.SetNamespacePolicy(ns, policy); err != nil {
		return httperror.InternalServerError("Unable to update namespace access policies", err)
	}
	return response.JSON(w, policy)
}
