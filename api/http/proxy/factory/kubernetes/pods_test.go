package kubernetes

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
	policy "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fakePodTransport func(*http.Request) (*http.Response, error)

func (f fakePodTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func (f *fakeAccount) GetNamespaceAccessPolicies() (map[string]portainer.K8sNamespaceAccessPolicy, error) {
	return map[string]portainer.K8sNamespaceAccessPolicy{"dev": {UserAccessPolicies: portainer.UserAccessPolicies{7: {}}}}, nil
}

func TestManagedPodRestart(t *testing.T) {
	_, ds, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	role, err := authorization.Builtins().CustomRole(0, "on-call", "", []portainer.Authorization{authorization.KubernetesWorkloadRestart})
	require.NoError(t, err)
	require.NoError(t, ds.Role().Create(&role))
	ep := &portainer.Endpoint{ID: 29, Type: portainer.AgentOnKubernetesEnvironment, GroupID: 1, UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: role.ID}}}
	ep.Kubernetes.Configuration.RestrictDefaultNamespace = true
	b := security.NewRequestBouncer(ds, nil, nil)
	account := &fakeAccount{}
	b.KubeClient = func(*portainer.Endpoint) (portainer.KubeClient, error) { return account, nil }
	const podPath = "/api/v1/namespaces/dev/pods/web-1"
	for _, tc := range []struct {
		kind, namespace string
		controller      bool
		want            int
	}{
		{"ReplicaSet", "dev", true, 201},
		{"DaemonSet", "dev", true, 429},
		{"StatefulSet", "dev", true, 409},
		{"Job", "dev", true, 403},
		{"ReplicaSet", "prod", true, 403},
		{"StatefulSet", "dev", false, 403},
		{"", "dev", false, 403},
	} {
		t.Run(tc.kind+"-"+tc.namespace, func(t *testing.T) {
			controller := tc.controller
			pod := metav1.PartialObjectMetadata{
				TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: tc.namespace, UID: "original", ResourceVersion: "43"},
			}
			if tc.kind != "" {
				pod.OwnerReferences = []metav1.OwnerReference{{Controller: &controller, APIVersion: "apps/v1", Kind: tc.kind, UID: "owner"}}
			}
			data, err := json.Marshal(pod)
			require.NoError(t, err)
			for _, prefix := range []string{"", "/kubernetes"} {
				var calls []string
				rt := &http.Transport{}
				rt.RegisterProtocol("fake", fakePodTransport(func(r *http.Request) (*http.Response, error) {
					calls = append(calls, r.Method)
					require.Equal(t, "Bearer mock", r.Header.Get("Authorization"))
					if r.Method == http.MethodGet {
						require.Equal(t, prefix+podPath, r.URL.Path)
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
					}
					require.Equal(t, http.MethodPost, r.Method)
					require.Equal(t, prefix+podPath+"/eviction", r.URL.Path)
					require.Equal(t, "application/json", r.Header.Get("Content-Type"))
					var evict policy.Eviction
					require.NoError(t, json.NewDecoder(r.Body).Decode(&evict))
					require.Equal(t, "policy/v1", evict.APIVersion)
					require.Equal(t, "Eviction", evict.Kind)
					require.Equal(t, "web-1", evict.Name)
					require.Equal(t, "dev", evict.Namespace)
					require.NotNil(t, evict.DeleteOptions)
					require.Equal(t, &metav1.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion}, evict.DeleteOptions.Preconditions)
					return &http.Response{StatusCode: tc.want, Body: http.NoBody}, nil
				}))
				manager := &tokenManager{kubecli: account, tokenCache: newTokenCache()}
				tr := newBaseTransport(rt, manager, ep, nil, ds)
				r := httptest.NewRequest(http.MethodDelete, "/29/kubernetes"+podPath, nil)
				r = r.WithContext(security.StoreTokenData(r, &portainer.TokenData{ID: 7, Role: portainer.StandardUserRole}))
				require.NoError(t, b.AuthorizedEndpointOperation(r, ep))
				r.URL.Path, r.URL.Scheme, r.URL.Host = prefix+podPath, "fake", "unit.test"
				_, err = tr.prepareRoundTrip(r)
				require.NoError(t, err)
				resp, err := tr.RoundTrip(r)
				require.NoError(t, err)
				require.Equal(t, tc.want, resp.StatusCode)
				resp.Body.Close()
				if tc.want == http.StatusForbidden {
					require.Equal(t, []string{"GET"}, calls)
				} else {
					require.Equal(t, []string{"GET", "POST"}, calls)
				}
			}
		})
	}
}
