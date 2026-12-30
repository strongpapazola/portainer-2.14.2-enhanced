package authorization

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestEffectiveEnvironmentRole(t *testing.T) {
	teams := []portainer.TeamMembership{{TeamID: 1}, {TeamID: 2}}
	ep := &portainer.Endpoint{TeamAccessPolicies: portainer.TeamAccessPolicies{1: {RoleID: Operator}, 2: {RoleID: ReadOnly}}}
	group := &portainer.EndpointGroup{TeamAccessPolicies: portainer.TeamAccessPolicies{1: {RoleID: EnvironmentAdmin}}}
	require.Equal(t, ReadOnly, EffectiveRole(ep, group, 9, teams))
	require.Equal(t, ReadOnly, EffectiveRole(ep, group, 9, []portainer.TeamMembership{teams[1], teams[0]}))
	group.UserAccessPolicies = portainer.UserAccessPolicies{9: {RoleID: Helpdesk}}
	require.Equal(t, Helpdesk, EffectiveRole(ep, group, 9, teams))
	ep.UserAccessPolicies = portainer.UserAccessPolicies{9: {}}
	require.Equal(t, Standard, EffectiveRole(ep, group, 9, teams))
	ep.UserAccessPolicies[9] = portainer.AccessPolicy{RoleID: 99}
	require.Zero(t, EffectiveRole(ep, group, 9, teams))
	require.Error(t, ValidateRoles(ep.UserAccessPolicies, nil))
	require.Error(t, ValidateRoles(nil, portainer.TeamAccessPolicies{1: {RoleID: -1}}))
	require.NoError(t, ValidateRoles(group.UserAccessPolicies, ep.TeamAccessPolicies))
	require.Zero(t, EffectiveRole(ep, nil, 8, nil))
	ep.TeamAccessPolicies = nil
	require.Equal(t, EnvironmentAdmin, EffectiveRole(ep, group, 8, teams))
	require.Len(t, Roles(), 5)
}
