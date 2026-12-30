package roles

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/authorization"
)

type roleInput struct {
	Name        string
	Description string
	Actions     []portainer.Authorization
}

func (h *Handler) writeRole(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	var input roleInput
	if r.Method != http.MethodDelete {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil || dec.Decode(new(interface{})) != io.EOF {
			return httperror.NewError(http.StatusBadRequest, "Invalid custom role payload", err)
		}
	}
	h.write.Lock()
	defer h.write.Unlock()
	c, err := authorization.LoadCatalog(h.DataStore)
	if err != nil {
		return httperror.InternalServerError("Cannot load roles", err)
	}
	var id portainer.RoleID
	if r.Method != http.MethodPost {
		n, err := request.RetrieveNumericRouteVariableValue(r, "id")
		id = portainer.RoleID(n)
		if err != nil || !c[id].Custom {
			return httperror.NewError(http.StatusNotFound, "Custom role not found", err)
		}
	}
	if r.Method == http.MethodDelete {
		used, err := h.inUse(id)
		if err != nil {
			return httperror.InternalServerError("Cannot check assignments", err)
		}
		if used {
			return httperror.NewError(http.StatusConflict, "Remove environment and group assignments first", nil)
		}
		if err = h.DataStore.Role().DeleteRole(id); err != nil {
			return httperror.InternalServerError("Cannot delete role", err)
		}
		return response.Empty(w)
	}
	role, err := c.CustomRole(id, input.Name, input.Description, input.Actions)
	if err != nil {
		return httperror.NewError(http.StatusBadRequest, "Invalid role", err)
	}
	for _, other := range c {
		if other.ID != id && strings.EqualFold(role.Name, other.Name) {
			return httperror.NewError(http.StatusConflict, "Role name already exists", nil)
		}
	}
	if id == 0 {
		err = h.DataStore.Role().Create(&role)
	} else {
		err = h.DataStore.Role().UpdateRole(id, &role)
	}
	if err != nil {
		return httperror.InternalServerError("Cannot save role", err)
	}
	return response.JSON(w, role)
}

func (h *Handler) inUse(id portainer.RoleID) (bool, error) {
	used := func(users portainer.UserAccessPolicies, teams portainer.TeamAccessPolicies) bool {
		for _, p := range users {
			if p.RoleID == id {
				return true
			}
		}
		for _, p := range teams {
			if p.RoleID == id {
				return true
			}
		}
		return false
	}
	eps, err := h.DataStore.Endpoint().Endpoints()
	if err != nil {
		return false, err
	}
	for _, e := range eps {
		if used(e.UserAccessPolicies, e.TeamAccessPolicies) {
			return true, nil
		}
	}
	groups, err := h.DataStore.EndpointGroup().EndpointGroups()
	if err != nil {
		return false, err
	}
	for _, g := range groups {
		if used(g.UserAccessPolicies, g.TeamAccessPolicies) {
			return true, nil
		}
	}
	return false, nil
}
