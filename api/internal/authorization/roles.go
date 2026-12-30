package authorization

import (
	"errors"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	EnvironmentAdmin portainer.RoleID = 1
	Helpdesk         portainer.RoleID = 2
	Standard         portainer.RoleID = 3
	ReadOnly         portainer.RoleID = 4
	Operator         portainer.RoleID = 5
)

// Higher numbers win when multiple teams grant access at the same scope.
// Prefer the more restrictive role. Direct user assignments take precedence.
var rolePriority = map[portainer.RoleID]int{
	EnvironmentAdmin: 1, Standard: 2, Operator: 3, Helpdesk: 4, ReadOnly: 5,
}

func Roles() []portainer.Role {
	viewer := DefaultEndpointAuthorizationsForReadOnlyUserRole(false)
	delete(viewer, portainer.OperationDockerContainerLogs)
	delete(viewer, portainer.OperationDockerServiceLogs)
	delete(viewer, portainer.OperationDockerTaskLogs)
	operator := DefaultEndpointAuthorizationsForReadOnlyUserRole(false)
	for _, op := range []portainer.Authorization{
		portainer.OperationDockerContainerStart, portainer.OperationDockerContainerStop,
		portainer.OperationDockerContainerRestart, portainer.OperationDockerContainerPause,
		portainer.OperationDockerContainerUnpause,
	} {
		operator[op] = true
	}
	roles := []portainer.Role{
		{ID: EnvironmentAdmin, Name: "Environment administrator", Description: "Manage Docker resources and stacks in this environment and mark Kubernetes namespaces as system.", Authorizations: DefaultEndpointAuthorizationsForEndpointAdministratorRole()},
		{ID: Standard, Name: "Standard user", Description: "Manage assigned resources within existing environment restrictions.", Authorizations: DefaultEndpointAuthorizationsForStandardUserRole(false)},
		{ID: Operator, Name: "Operator", Description: "Read assigned resources and logs, start, stop, restart, pause or resume containers, and scale Kubernetes workloads.", Authorizations: operator},
		{ID: Helpdesk, Name: "Helpdesk", Description: "Read assigned resources and workload logs without changing workloads.", Authorizations: DefaultEndpointAuthorizationsForHelpDeskRole(false)},
		{ID: ReadOnly, Name: "Read-only user", Description: "Read assigned resources without workload logs, shell access or changes.", Authorizations: viewer},
	}
	for i := range roles {
		role := &roles[i]
		role.Priority = rolePriority[role.ID]
		if role.ID != ReadOnly {
			role.Authorizations[KubernetesLogs] = true
		}
		if role.ID == Operator || !Restricted(role.ID) {
			role.Authorizations[KubernetesScale] = true
		}
		if !Restricted(role.ID) {
			for _, op := range []portainer.Authorization{KubernetesWorkloadCreate, KubernetesWorkloadEdit, KubernetesWorkloadDelete, KubernetesWorkloadRestart, KubernetesPodExec} {
				role.Authorizations[op] = true
			}
		}
		if Restricted(role.ID) {
			for _, op := range []portainer.Authorization{portainer.OperationDockerSecretInspect, portainer.OperationDockerSecretList, portainer.OperationPortainerStackFile, portainer.OperationDockerContainerArchiveInfo, portainer.OperationDockerImageGet, portainer.OperationDockerImageGetAll, portainer.OperationPortainerWebhookList, portainer.EndpointResourcesAccess} {
				delete(role.Authorizations, op)
			}
		}
	}
	return roles
}

func Restricted(role portainer.RoleID) bool {
	return role != EnvironmentAdmin && role != Standard
}

const (
	KubernetesLogs            portainer.Authorization = "KubernetesPodLogs"
	KubernetesScale           portainer.Authorization = "KubernetesWorkloadScale"
	KubernetesWorkloadCreate  portainer.Authorization = "KubernetesWorkloadCreate"
	KubernetesWorkloadEdit    portainer.Authorization = "KubernetesWorkloadEdit"
	KubernetesWorkloadDelete  portainer.Authorization = "KubernetesWorkloadDelete"
	KubernetesWorkloadRestart portainer.Authorization = "KubernetesWorkloadRestart"
	KubernetesPodExec         portainer.Authorization = "KubernetesPodExec"
)

var selectable = map[portainer.Authorization]bool{
	portainer.OperationDockerContainerStart: true, portainer.OperationDockerContainerStop: true,
	portainer.OperationDockerContainerRestart: true, portainer.OperationDockerContainerPause: true,
	portainer.OperationDockerContainerUnpause: true, portainer.OperationDockerContainerLogs: true,
	portainer.OperationDockerServiceLogs: true, portainer.OperationDockerTaskLogs: true,
	KubernetesLogs: true, KubernetesScale: true,
	KubernetesWorkloadCreate: true, KubernetesWorkloadEdit: true, KubernetesWorkloadDelete: true,
	KubernetesWorkloadRestart: true, KubernetesPodExec: true,
}

// Catalog is an immutable snapshot for one request. Never trust a stored
// authorization map or priority supplied by a client or a legacy CE database.
type Catalog map[portainer.RoleID]portainer.Role

func Builtins() Catalog {
	c := Catalog{}
	for _, r := range Roles() {
		c[r.ID] = r
	}
	return c
}

func (c Catalog) CustomRole(id portainer.RoleID, name, description string, actions []portainer.Authorization) (portainer.Role, error) {
	r := portainer.Role{ID: id, Custom: true, Name: strings.TrimSpace(name), Description: strings.TrimSpace(description), Actions: actions, Priority: 6, Authorizations: copyPermissions(c[ReadOnly].Authorizations)}
	if r.Name == "" || len(r.Name) > 80 || len(r.Description) > 512 || len(actions) > len(selectable) {
		return portainer.Role{}, errors.New("invalid custom role name, description or actions")
	}
	for _, op := range actions {
		if !selectable[op] || r.Authorizations[op] {
			return portainer.Role{}, errors.New("unknown or duplicate role action")
		}
		r.Authorizations[op] = true
	}
	return r, nil
}

func LoadCatalog(store dataservices.DataStore) (Catalog, error) {
	c := Builtins()
	if store.Role() == nil {
		return c, nil
	}
	rows, err := store.Role().Roles()
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.ID <= 1000 || !row.Custom {
			continue
		}
		r, err := c.CustomRole(row.ID, row.Name, row.Description, row.Actions)
		if err == nil {
			c[row.ID] = r
		}
	}
	return c, nil
}

func (c Catalog) lookup(id portainer.RoleID) portainer.Role {
	if id == 0 {
		id = Standard
	}
	return c[id]
}

func (c Catalog) ValidateRoles(users portainer.UserAccessPolicies, teams portainer.TeamAccessPolicies) error {
	for _, p := range users {
		if c.lookup(p.RoleID).ID == 0 {
			return errors.New("invalid user role")
		}
	}
	for _, p := range teams {
		if c.lookup(p.RoleID).ID == 0 {
			return errors.New("invalid team role")
		}
	}
	return nil
}

// Intersect keeps only common permissions for overlapping team grants.
// Custom roles always remain restricted, even when combined with an admin.
func Intersect(a, b portainer.Role) portainer.Role {
	if a.ID == 0 || b.ID == 0 {
		return portainer.Role{}
	}
	if a.Priority < b.Priority || (a.Priority == b.Priority && a.ID > b.ID) {
		a, b = b, a
	}
	if !a.Custom || !Restricted(b.ID) {
		return a
	}
	a.Authorizations = copyPermissions(a.Authorizations)
	for op := range a.Authorizations {
		if !b.Authorizations[op] {
			delete(a.Authorizations, op)
		}
	}
	actions := make([]portainer.Authorization, 0, len(a.Actions))
	for _, action := range a.Actions {
		if a.Authorizations[action] {
			actions = append(actions, action)
		}
	}
	a.Actions = actions
	return a
}

func (c Catalog) Resolve(endpoint *portainer.Endpoint, group *portainer.EndpointGroup, user portainer.UserID, memberships []portainer.TeamMembership) portainer.Role {
	if group == nil {
		group = &portainer.EndpointGroup{}
	}
	if p, ok := endpoint.UserAccessPolicies[user]; ok {
		return c.lookup(p.RoleID)
	}
	if p, ok := group.UserAccessPolicies[user]; ok {
		return c.lookup(p.RoleID)
	}
	for _, policies := range []portainer.TeamAccessPolicies{endpoint.TeamAccessPolicies, group.TeamAccessPolicies} {
		var selected portainer.Role
		for _, m := range memberships {
			if p, ok := policies[m.TeamID]; ok {
				r := c.lookup(p.RoleID)
				if r.ID == 0 {
					return portainer.Role{}
				}
				if selected.ID == 0 {
					selected = r
				} else {
					selected = Intersect(selected, r)
				}
			}
		}
		if selected.ID != 0 {
			return selected
		}
	}
	return portainer.Role{}
}

func (c Catalog) NamespaceRoles(env portainer.Role, policies map[string]portainer.K8sNamespaceAccessPolicy, restrictDefault bool, user portainer.UserID, memberships []portainer.TeamMembership) map[string]portainer.Role {
	result := map[string]portainer.Role{}
	if !restrictDefault {
		result["default"] = env
	}
	for ns, policy := range policies {
		// This namespace contains the policy ConfigMap and Hub service accounts.
		if ns == "portainer" || len(validation.IsDNS1123Label(ns)) != 0 {
			continue
		}
		ep := portainer.Endpoint{UserAccessPolicies: policy.UserAccessPolicies, TeamAccessPolicies: policy.TeamAccessPolicies}
		r := c.Resolve(&ep, nil, user, memberships)
		if r.ID == 0 && ns == "default" && !restrictDefault {
			// Only an absent grant may inherit the open default. An unknown ID must deny.
			if !userAccess(user, policy.UserAccessPolicies, policy.TeamAccessPolicies, memberships) {
				continue
			}
		}
		result[ns] = Intersect(env, r)
	}
	return result
}

func (service *Service) roleForUser(user portainer.UserID, id portainer.EndpointID) (portainer.Role, error) {
	endpoint, err := service.dataStore.Endpoint().Endpoint(id)
	if err != nil {
		return portainer.Role{}, err
	}
	group, err := service.dataStore.EndpointGroup().EndpointGroup(endpoint.GroupID)
	if err != nil {
		return portainer.Role{}, err
	}
	teams, err := service.dataStore.TeamMembership().TeamMembershipsByUserID(user)
	if err != nil {
		return portainer.Role{}, err
	}
	c, err := LoadCatalog(service.dataStore)
	if err != nil {
		return portainer.Role{}, err
	}
	return c.Resolve(endpoint, group, user, teams), nil
}

func (service *Service) RoleForUser(user portainer.UserID, id portainer.EndpointID) (portainer.RoleID, error) {
	role, err := service.roleForUser(user, id)
	return role.ID, err
}

func copyPermissions(src portainer.Authorizations) portainer.Authorizations {
	out := make(portainer.Authorizations, len(src))
	for key, value := range src {
		out[key] = value
	}
	return out
}
