package authorization

import (
	"errors"
	portainer "github.com/portainer/portainer/api"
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

func normalize(id portainer.RoleID) portainer.RoleID {
	if id == 0 {
		return Standard
	} // Existing CE grants did not specify a role.
	if rolePriority[id] == 0 {
		return 0
	}
	return id
}

func ValidateRoles(users portainer.UserAccessPolicies, teams portainer.TeamAccessPolicies) error {
	for _, p := range users {
		if normalize(p.RoleID) == 0 {
			return errors.New("invalid user environment role")
		}
	}
	for _, p := range teams {
		if normalize(p.RoleID) == 0 {
			return errors.New("invalid team environment role")
		}
	}
	return nil
}

// EffectiveRole returns zero for no grant or a malformed policy. Never fall
// through from an invalid override to a broader inherited grant.
func EffectiveRole(endpoint *portainer.Endpoint, group *portainer.EndpointGroup, user portainer.UserID, memberships []portainer.TeamMembership) portainer.RoleID {
	if group == nil {
		group = &portainer.EndpointGroup{}
	}
	if p, ok := endpoint.UserAccessPolicies[user]; ok {
		return normalize(p.RoleID)
	}
	if p, ok := group.UserAccessPolicies[user]; ok {
		return normalize(p.RoleID)
	}
	for _, policies := range []portainer.TeamAccessPolicies{endpoint.TeamAccessPolicies, group.TeamAccessPolicies} {
		var selected portainer.RoleID
		for _, membership := range memberships {
			if p, ok := policies[membership.TeamID]; ok {
				id := normalize(p.RoleID)
				if id == 0 {
					return 0
				}
				if rolePriority[id] > rolePriority[selected] {
					selected = id
				}
			}
		}
		if selected != 0 {
			return selected
		}
	}
	return 0
}

func (service *Service) RoleForUser(user portainer.UserID, id portainer.EndpointID) (portainer.RoleID, error) {
	endpoint, err := service.dataStore.Endpoint().Endpoint(id)
	if err != nil {
		return 0, err
	}
	group, err := service.dataStore.EndpointGroup().EndpointGroup(endpoint.GroupID)
	if err != nil {
		return 0, err
	}
	teams, err := service.dataStore.TeamMembership().TeamMembershipsByUserID(user)
	if err != nil {
		return 0, err
	}
	return EffectiveRole(endpoint, group, user, teams), nil
}
