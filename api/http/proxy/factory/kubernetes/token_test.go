package kubernetes

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
)

type fakeAccount struct {
	portainer.KubeClient
	calls int
}

func (f *fakeAccount) SetupUserServiceAccount(int, map[string]portainer.K8sNamespacePermission) error {
	f.calls++
	return nil
}
func (f *fakeAccount) GetServiceAccountBearerToken(int) (string, error) { return "mock", nil }

func TestCachedTokenReconcilesGrants(t *testing.T) {
	f := &fakeAccount{}
	mgr := tokenManager{tokenCache: newTokenCache(), kubecli: f}
	c := authorization.Builtins()
	roles := map[string]portainer.Role{"dev": c[authorization.Operator]}
	for i := 0; i < 2; i++ {
		_, err := mgr.tokenForRoles(7, roles)
		require.NoError(t, err)
	}
	require.Equal(t, 1, f.calls)
	roles["dev"] = c[authorization.ReadOnly]
	_, err := mgr.tokenForRoles(7, roles)
	require.NoError(t, err)
	require.Equal(t, 2, f.calls)
	delete(roles, "dev")
	_, err = mgr.tokenForRoles(7, roles)
	require.NoError(t, err)
	require.Equal(t, 3, f.calls)
	_, err = mgr.tokenForRoles(7, nil)
	require.Error(t, err)
}

func TestGranularTokensReconcileOnActionChanges(t *testing.T) {
	account := &fakeAccount{}
	mgr := tokenManager{tokenCache: newTokenCache(), kubecli: account}
	c := authorization.Builtins()
	roles := map[string]portainer.Role{"denied": {}, "portainer": c[authorization.Standard], "prod": c[authorization.ReadOnly]}
	for i, tc := range []struct {
		action portainer.Authorization
		want   portainer.K8sNamespacePermission
	}{
		{authorization.KubernetesWorkloadCreate, portainer.K8sNamespacePermission{WorkloadCreate: true}},
		{authorization.KubernetesWorkloadEdit, portainer.K8sNamespacePermission{WorkloadEdit: true}},
		{authorization.KubernetesWorkloadDelete, portainer.K8sNamespacePermission{WorkloadDelete: true}},
		{authorization.KubernetesWorkloadRestart, portainer.K8sNamespacePermission{WorkloadRestart: true}},
		{authorization.KubernetesPodExec, portainer.K8sNamespacePermission{PodExec: true}},
	} {
		role, err := c.CustomRole(1001, "test", "", []portainer.Authorization{tc.action})
		require.NoError(t, err)
		roles["dev"] = role
		_, err = mgr.tokenForRoles(7, roles)
		require.NoError(t, err)
		require.Equal(t, i+1, account.calls)
		require.Equal(t, map[string]portainer.K8sNamespacePermission{"dev": tc.want, "prod": {}}, mgr.tokenCache.permissions[7])
	}
	roles["dev"] = c[authorization.ReadOnly]
	_, err := mgr.tokenForRoles(7, roles)
	require.NoError(t, err)
	require.Equal(t, portainer.K8sNamespacePermission{}, mgr.tokenCache.permissions[7]["dev"])
}

type emptyAccount struct{ fakeAccount }

func (f *emptyAccount) GetServiceAccountBearerToken(int) (string, error) { return "", nil }

func TestMissingUserTokenFailsClosed(t *testing.T) {
	mgr := tokenManager{tokenCache: newTokenCache(), kubecli: &emptyAccount{}}
	_, err := mgr.tokenForRoles(7, map[string]portainer.Role{"dev": authorization.Builtins()[authorization.ReadOnly]})
	require.Error(t, err)
	_, ok := mgr.tokenCache.getToken(7)
	require.False(t, ok)
}

func TestTokenCacheRejectsCrossEnvironmentConsole(t *testing.T) {
	cache := NewTokenCacheManager().GetOrCreateTokenCache(29)
	account := &fakeAccount{}
	mgr := tokenManager{tokenCache: cache, kubecli: account}
	_, err := mgr.GetUserServiceAccountToken(7, 30)
	require.Error(t, err)
	require.Zero(t, account.calls)
}
