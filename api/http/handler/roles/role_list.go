package roles

import (
	portainer "github.com/portainer/portainer/api"
	"net/http"
	"sort"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/response"
	"github.com/portainer/portainer/api/internal/authorization"
)

// @id RoleList
// @summary List roles
// @description List all roles available for use
// @description **Access policy**: administrator
// @tags roles
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {array} portainer.Role "Success"
// @failure 500 "Server error"
// @router /roles [get]
func (handler *Handler) roleList(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	catalog, err := authorization.LoadCatalog(handler.DataStore)
	if err != nil {
		return httperror.InternalServerError("Unable to load roles", err)
	}
	roles := make([]portainer.Role, 0, len(catalog))
	for _, r := range catalog {
		roles = append(roles, r)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].ID < roles[j].ID })
	return response.JSON(w, roles)
}
