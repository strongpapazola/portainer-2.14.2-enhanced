package security

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gorilla/websocket"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/authorization"
	"k8s.io/apimachinery/pkg/util/validation"
)

var (
	kubernetesProxyPath = regexp.MustCompile("^/[0-9]+/(?:agent/)?kubernetes(?:/|$)")
	appsWorkload        = regexp.MustCompile("^/kubernetes/apis/apps/v1/namespaces/([a-z0-9-]+)/(?:deployments|daemonsets|statefulsets|replicasets)(?:/([a-z0-9.-]+))?$")
	batchWorkload       = regexp.MustCompile("^/kubernetes/apis/batch/v1/namespaces/([a-z0-9-]+)/(?:jobs|cronjobs)(?:/([a-z0-9.-]+))?$")
	restartPod          = regexp.MustCompile("^/kubernetes/api/v1/namespaces/([a-z0-9-]+)/pods/([a-z0-9.-]+)$")
)

// Only the existing application console may upgrade. Validate the same target
// for the local handler and the agent before either receives a user token.
func validPodConsole(r *http.Request, endpointID portainer.EndpointID) bool {
	if r.Method != http.MethodGet || r.URL.RawPath != "" || !websocket.IsWebSocketUpgrade(r) ||
		len(r.Header.Values("Upgrade")) != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		r.Header.Get("X-HTTP-Method-Override") != "" || r.ContentLength != 0 {
		return false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	for key, values := range q {
		switch key {
		case "endpointId", "namespace", "podName", "containerName", "command", "token":
			if len(values) != 1 || values[0] != r.FormValue(key) {
				return false
			}
		default:
			return false
		}
	}
	return q.Get("endpointId") == strconv.Itoa(int(endpointID)) && q.Get("command") != "" &&
		q.Get("namespace") != "portainer" && len(validation.IsDNS1123Label(q.Get("namespace"))) == 0 &&
		len(validation.IsDNS1123Subdomain(q.Get("podName"))) == 0 && len(validation.IsDNS1123Label(q.Get("containerName"))) == 0
}

func allowsWorkloadOperation(role portainer.Role, target string, r *http.Request) bool {
	if r.URL.RawPath != "" || !role.Custom {
		return false
	}
	if m := restartPod.FindStringSubmatch(target); m != nil {
		// The proxy will verify ownership and issue a conditional eviction.
		return r.Method == http.MethodDelete && role.Authorizations[authorization.KubernetesWorkloadRestart] &&
			m[1] != "portainer" && len(validation.IsDNS1123Label(m[1])) == 0 &&
			r.ContentLength == 0 && r.URL.RawQuery == "" && len(validation.IsDNS1123Subdomain(m[2])) == 0
	}
	m := appsWorkload.FindStringSubmatch(target)
	if m == nil {
		m = batchWorkload.FindStringSubmatch(target)
	}
	if m == nil || len(validation.IsDNS1123Label(m[1])) != 0 || m[1] == "portainer" {
		return false
	}
	if m[2] == "" {
		return r.Method == http.MethodPost && role.Authorizations[authorization.KubernetesWorkloadCreate]
	}
	if len(validation.IsDNS1123Subdomain(m[2])) != 0 {
		return false
	}
	switch r.Method {
	case http.MethodDelete:
		return r.ContentLength == 0 && role.Authorizations[authorization.KubernetesWorkloadDelete]
	case http.MethodPatch:
		// Server-side apply may also create a missing object.
		if len(r.Header.Values("Content-Type")) != 1 {
			return false
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || (media != "application/json-patch+json" && media != "application/merge-patch+json" && media != "application/strategic-merge-patch+json") {
			return false
		}
		fallthrough
	case http.MethodPut:
		return role.Authorizations[authorization.KubernetesWorkloadEdit]
	}
	return false
}
