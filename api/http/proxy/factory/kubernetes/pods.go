package kubernetes

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	policy "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

func (transport *baseTransport) proxyPodsRequest(request *http.Request, namespace, requestPath string) (*http.Response, error) {
	if request.Method == http.MethodDelete {
		if security.RestrictedNamespace(request.Context(), namespace) {
			return transport.restartPod(request, namespace, strings.TrimPrefix(requestPath, "pods/"))
		}
		transport.refreshRegistry(request, namespace)
	}
	return transport.executeKubernetesRequest(request)
}

// The existing Redeploy action sends one DELETE per pod. Restricted roles
// never receive pod delete. Use the same user credentials for both requests.
func (transport *baseTransport) restartPod(request *http.Request, namespace, name string) (*http.Response, error) {
	role := security.NamespaceRoles(request.Context(), transport.endpoint.ID)[namespace]
	if role.ID == 0 || !role.Custom || !role.Authorizations[authorization.KubernetesWorkloadRestart] ||
		len(validation.IsDNS1123Subdomain(name)) != 0 || request.URL.RawQuery != "" || request.ContentLength != 0 {
		return forbiddenRestart(), nil
	}
	get := request.Clone(request.Context())
	get.Method, get.Body = http.MethodGet, nil
	get.Header.Set("Accept", "application/json")
	get.Header.Del("Accept-Encoding")
	resp, err := transport.executeKubernetesRequest(get)
	if err != nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	defer resp.Body.Close()
	var pod metav1.PartialObjectMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&pod); err != nil {
		return nil, err
	}
	owner := metav1.GetControllerOf(&pod)
	if pod.Kind != "Pod" || pod.APIVersion != "v1" || pod.Namespace != namespace || pod.Name != name ||
		pod.UID == "" || pod.ResourceVersion == "" || pod.DeletionTimestamp != nil ||
		owner == nil || owner.APIVersion != "apps/v1" || owner.UID == "" ||
		(owner.Kind != "ReplicaSet" && owner.Kind != "StatefulSet" && owner.Kind != "DaemonSet") {
		return forbiddenRestart(), nil
	}

	// Protect against pod replacement or ownership changes between GET and eviction.
	body, err := json.Marshal(policy.Eviction{
		TypeMeta:   metav1.TypeMeta{Kind: "Eviction", APIVersion: "policy/v1"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{
			UID: &pod.UID, ResourceVersion: &pod.ResourceVersion,
		}},
	})
	if err != nil {
		return nil, err
	}
	evict := request.Clone(request.Context())
	evict.Method = http.MethodPost
	evict.URL.Path += "/eviction"
	evict.Body = io.NopCloser(bytes.NewReader(body))
	evict.ContentLength = int64(len(body))
	evict.Header.Set("Content-Type", "application/json")
	evict.Header.Del("Content-Encoding")
	evict.Header.Del("Content-Length")
	return transport.executeKubernetesRequest(evict)
}

func forbiddenRestart() *http.Response {
	const message = "{\"message\":\"Restart requires a managed pod in an authorized namespace\"}"
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		ContentLength: int64(len(message)),
		Body:          io.NopCloser(strings.NewReader(message)),
	}
}
