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
	require.Equal(t, ReadOnly, Builtins().Resolve(ep, group, 9, teams).ID)
	require.Equal(t, ReadOnly, Builtins().Resolve(ep, group, 9, []portainer.TeamMembership{teams[1], teams[0]}).ID)
	group.UserAccessPolicies = portainer.UserAccessPolicies{9: {RoleID: Helpdesk}}
	require.Equal(t, Helpdesk, Builtins().Resolve(ep, group, 9, teams).ID)
	ep.UserAccessPolicies = portainer.UserAccessPolicies{9: {}}
	require.Equal(t, Standard, Builtins().Resolve(ep, group, 9, teams).ID)
	ep.UserAccessPolicies[9] = portainer.AccessPolicy{RoleID: 99}
	require.Zero(t, Builtins().Resolve(ep, group, 9, teams).ID)
	require.Error(t, Builtins().ValidateRoles(ep.UserAccessPolicies, nil))
	require.Error(t, Builtins().ValidateRoles(nil, portainer.TeamAccessPolicies{1: {RoleID: -1}}))
	require.NoError(t, Builtins().ValidateRoles(group.UserAccessPolicies, ep.TeamAccessPolicies))
	require.Zero(t, Builtins().Resolve(ep, nil, 8, nil).ID)
	ep.TeamAccessPolicies = nil
	require.Equal(t, EnvironmentAdmin, Builtins().Resolve(ep, group, 8, teams).ID)
	require.Len(t, Roles(), 5)
}

func TestCustomIntersectionAndLegacyNamespaces(t *testing.T) {
	c := Builtins()
	var err error
	c[1001], err = c.CustomRole(1001, "Scaler", "", []portainer.Authorization{KubernetesScale})
	require.NoError(t, err)
	c[1002], err = c.CustomRole(1002, "Logs", "", []portainer.Authorization{KubernetesLogs})
	require.NoError(t, err)
	teams := []portainer.TeamMembership{{TeamID: 1}, {TeamID: 2}}
	policy := portainer.K8sNamespaceAccessPolicy{TeamAccessPolicies: portainer.TeamAccessPolicies{1: {RoleID: 1001}, 2: {RoleID: 1002}}}
	policies := map[string]portainer.K8sNamespaceAccessPolicy{"test": policy, "default": {UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: 9000}}}}
	for _, members := range [][]portainer.TeamMembership{teams, {teams[1], teams[0]}} {
		roles := c.NamespaceRoles(c[Standard], policies, false, 7, members)
		require.Zero(t, roles["default"].ID)
		require.NotZero(t, roles["test"].ID)
		require.False(t, roles["test"].Authorizations[KubernetesLogs])
		require.False(t, roles["test"].Authorizations[KubernetesScale])
	}
	policy.UserAccessPolicies = portainer.UserAccessPolicies{7: {}}
	policies["test"] = policy
	require.Equal(t, Standard, c.NamespaceRoles(c[Standard], policies, false, 7, teams)["test"].ID)
	require.Equal(t, ReadOnly, c.NamespaceRoles(c[ReadOnly], policies, false, 7, teams)["test"].ID)
	require.True(t, c[1001].Authorizations[KubernetesScale])
}

func TestCustomKubernetesActionIntersection(t *testing.T) {
	c := Builtins()
	first, err := c.CustomRole(1001, "creator", "", []portainer.Authorization{KubernetesWorkloadCreate, KubernetesWorkloadEdit})
	require.NoError(t, err)
	second, err := c.CustomRole(1002, "editor", "", []portainer.Authorization{KubernetesWorkloadEdit, KubernetesPodExec})
	require.NoError(t, err)

	combined := Intersect(first, second)
	require.False(t, combined.Authorizations[KubernetesWorkloadCreate])
	require.True(t, combined.Authorizations[KubernetesWorkloadEdit])
	require.False(t, combined.Authorizations[KubernetesPodExec])
}

func TestKubernetesActionCatalogAndNamespaceCaps(t *testing.T) {
	c := Builtins()
	actions := []portainer.Authorization{KubernetesWorkloadCreate, KubernetesWorkloadEdit, KubernetesWorkloadDelete, KubernetesWorkloadRestart, KubernetesPodExec}
	for _, op := range actions {
		for _, id := range []portainer.RoleID{ReadOnly, Helpdesk, Operator, Standard, EnvironmentAdmin} {
			require.Equal(t, !Restricted(id), c[id].Authorizations[op])
		}
		_, err := c.CustomRole(1001, "duplicate", "", []portainer.Authorization{op, op})
		require.Error(t, err)
	}
	var err error
	c[1001], err = c.CustomRole(1001, "all", "", actions)
	require.NoError(t, err)
	c[1002], err = c.CustomRole(1002, "on-call", "", []portainer.Authorization{KubernetesWorkloadRestart, KubernetesPodExec})
	require.NoError(t, err)
	c[1003], err = c.CustomRole(1003, "maintainer", "", []portainer.Authorization{KubernetesWorkloadEdit, KubernetesWorkloadRestart})
	require.NoError(t, err)
	teamPolicy := portainer.K8sNamespaceAccessPolicy{TeamAccessPolicies: portainer.TeamAccessPolicies{1: {RoleID: 1002}, 2: {RoleID: 1003}}}
	policies := map[string]portainer.K8sNamespaceAccessPolicy{
		"dev": teamPolicy, "portainer": teamPolicy, "invalid/name": teamPolicy,
		"prod": {UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: 1001}}},
	}
	for _, teams := range [][]portainer.TeamMembership{{{TeamID: 1}, {TeamID: 2}}, {{TeamID: 2}, {TeamID: 1}}} {
		roles := c.NamespaceRoles(c[1002], policies, true, 7, teams)
		require.Equal(t, []portainer.Authorization{KubernetesWorkloadRestart}, roles["dev"].Actions)
		require.False(t, roles["dev"].Authorizations[KubernetesPodExec])
		require.False(t, roles["dev"].Authorizations[KubernetesWorkloadEdit])
		require.True(t, roles["dev"].Authorizations[KubernetesWorkloadRestart])
		require.ElementsMatch(t, c[1002].Actions, roles["prod"].Actions)
		require.NotContains(t, roles, "invalid/name")
		require.NotContains(t, roles, "portainer")
		require.NotContains(t, roles, "default")
		require.Empty(t, Intersect(c[Operator], c[1001]).Actions)
	}
	require.Equal(t, actions, c[1001].Actions)
	require.True(t, c[1002].Authorizations[KubernetesPodExec])
}
