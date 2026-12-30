package kubernetes

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
	"testing"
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
