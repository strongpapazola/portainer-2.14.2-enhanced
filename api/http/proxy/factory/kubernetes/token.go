package kubernetes

import (
	"errors"
	"io/ioutil"
	"reflect"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/portainer/portainer/api/internal/endpointutils"
)

const defaultServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

type tokenManager struct {
	tokenCache *tokenCache
	kubecli    portainer.KubeClient
	dataStore  dataservices.DataStore
	adminToken string
}

// NewTokenManager returns a pointer to a new instance of tokenManager.
// If the useLocalAdminToken parameter is set to true, it will search for the local admin service account
// and associate it to the manager.
func NewTokenManager(kubecli portainer.KubeClient, dataStore dataservices.DataStore, cache *tokenCache, setLocalAdminToken bool) (*tokenManager, error) {
	tokenManager := &tokenManager{
		tokenCache: cache,
		kubecli:    kubecli,
		dataStore:  dataStore,
		adminToken: "",
	}

	if setLocalAdminToken {
		token, err := ioutil.ReadFile(defaultServiceAccountTokenFile)
		if err != nil {
			return nil, err
		}

		tokenManager.adminToken = string(token)
	}

	return tokenManager, nil
}

func (manager *tokenManager) GetAdminServiceAccountToken() string {
	return manager.adminToken
}

func (manager *tokenManager) GetUserServiceAccountToken(userID int, endpointID portainer.EndpointID) (string, error) {
	// Console and deploy requests resolve roles outside the HTTP proxy.
	if endpointID <= 0 || manager.tokenCache.endpointID != endpointID {
		return "", errors.New("Kubernetes token cache belongs to another environment")
	}
	endpoint, err := manager.dataStore.Endpoint().Endpoint(endpointID)
	if err != nil {
		return "", err
	}
	if endpoint.ID != endpointID || !endpointutils.IsKubernetesEndpoint(endpoint) {
		return "", errors.New("invalid Kubernetes environment")
	}
	group, err := manager.dataStore.EndpointGroup().EndpointGroup(endpoint.GroupID)
	if err != nil {
		return "", err
	}
	uid := portainer.UserID(userID)
	teams, err := manager.dataStore.TeamMembership().TeamMembershipsByUserID(uid)
	if err != nil {
		return "", err
	}
	c, err := authorization.LoadCatalog(manager.dataStore)
	if err != nil {
		return "", err
	}
	env := c.Resolve(endpoint, group, uid, teams)
	if env.ID == 0 {
		return "", errors.New("no environment access")
	}
	policies, err := manager.kubecli.GetNamespaceAccessPolicies()
	if err != nil {
		return "", err
	}
	roles := c.NamespaceRoles(env, policies, endpoint.Kubernetes.Configuration.RestrictDefaultNamespace, uid, teams)
	return manager.tokenForRoles(userID, roles)
}

func (manager *tokenManager) tokenForRoles(userID int, roles map[string]portainer.Role) (string, error) {
	if roles == nil {
		return "", errors.New("no namespace policy")
	}
	permissions := make(map[string]portainer.K8sNamespacePermission)
	for ns, role := range roles {
		if role.ID == 0 || ns == "portainer" {
			continue
		}
		permissions[ns] = portainer.K8sNamespacePermission{
			Edit:            !authorization.Restricted(role.ID),
			Logs:            role.Authorizations[authorization.KubernetesLogs],
			Scale:           role.Authorizations[authorization.KubernetesScale],
			WorkloadCreate:  role.Authorizations[authorization.KubernetesWorkloadCreate],
			WorkloadEdit:    role.Authorizations[authorization.KubernetesWorkloadEdit],
			WorkloadDelete:  role.Authorizations[authorization.KubernetesWorkloadDelete],
			WorkloadRestart: role.Authorizations[authorization.KubernetesWorkloadRestart],
			PodExec:         role.Authorizations[authorization.KubernetesPodExec],
		}
	}
	cache := manager.tokenCache
	cache.mutex.Lock()
	defer cache.mutex.Unlock()
	if token, ok := cache.getToken(userID); ok && reflect.DeepEqual(cache.permissions[userID], permissions) {
		return token, nil
	}
	cache.removeToken(userID)
	if err := manager.kubecli.SetupUserServiceAccount(userID, permissions); err != nil {
		return "", err
	}
	token, err := manager.kubecli.GetServiceAccountBearerToken(userID)
	if err != nil {
		return "", err
	}
	// Agents treat a missing service account token as an administrator request.
	if token == "" {
		return "", errors.New("empty user service account token")
	}
	cache.permissions[userID] = permissions
	cache.addToken(userID, token)
	return token, nil
}
