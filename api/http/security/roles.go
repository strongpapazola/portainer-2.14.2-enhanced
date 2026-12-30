package security

import (
	"context"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/authorization"
)

type environmentGrant struct {
	endpoint   portainer.EndpointID
	role       portainer.Role
	namespaces map[string]portainer.Role
}

func EnvironmentRole(ctx context.Context, id portainer.EndpointID) portainer.RoleID {
	return CurrentRole(ctx, id).ID
}

func CurrentRole(ctx context.Context, id portainer.EndpointID) portainer.Role {
	grant, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	if !ok || grant.endpoint != id {
		return portainer.Role{}
	}
	return grant.role
}

var (
	containerOperation = regexp.MustCompile("^/(agent/)?docker/(v[0-9]+[.][0-9]+/)?containers/[a-zA-Z0-9_][a-zA-Z0-9_.-]*/(start|stop|restart|pause|unpause)$")
	scaleOperation     = regexp.MustCompile("^/kubernetes/apis/apps/v1/namespaces/[a-z0-9-]+/(deployments|statefulsets|replicasets)/[a-z0-9.-]+/scale$")
	sensitiveRead      = regexp.MustCompile("(^|/)(exec|attach|portforward|proxy|redirect|secrets|archive|export|browse|unlockkey|join-token|file|websocket|credentials|token|shell|kubernetes-shell)(/|$)|/images/([^/]+/)?get$|/containers/[^/]+/attach[.]ws$")
	logRead            = regexp.MustCompile("(^|/)(log|logs)(/|$)")
)

func permits(role portainer.Role, id portainer.EndpointID, r *http.Request) bool {
	if role.ID == 0 {
		return false
	}
	if role.ID == authorization.EnvironmentAdmin {
		return true
	}
	// Native Kubernetes namespace administration is an environment-admin operation.
	if strings.HasPrefix(r.URL.Path, "/kubernetes/") && r.Method != http.MethodGet {
		return false
	}
	if role.ID == authorization.Standard {
		return true
	}
	if !role.Custom && role.ID != authorization.Operator && role.ID != authorization.Helpdesk && role.ID != authorization.ReadOnly {
		return false
	}

	p := r.URL.Path
	if p == "/websocket/pod" {
		return role.Authorizations[authorization.KubernetesPodExec] && validPodConsole(r, id)
	}
	if strings.ContainsAny(p, "%\\") || path.Clean(p) != strings.TrimSuffix(p, "/") ||
		r.Header.Get("Upgrade") != "" || r.Header.Get("X-HTTP-Method-Override") != "" {
		return false
	}
	prefix := "/" + strconv.Itoa(int(id))
	if strings.HasPrefix(p, prefix+"/") {
		target := strings.TrimPrefix(p, prefix)
		if r.Method == http.MethodPost && containerOperation.MatchString(target) && r.ContentLength == 0 {
			action := path.Base(target)
			return role.Authorizations[portainer.Authorization("DockerContainer"+strings.ToUpper(action[:1])+action[1:])]
		}
		if (r.Method == http.MethodPut || r.Method == http.MethodPatch) && scaleOperation.MatchString(target) {
			return role.Authorizations[authorization.KubernetesScale]
		}
		if strings.HasPrefix(target, "/kubernetes/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			return allowsWorkloadOperation(role, target, r)
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return AllowsResourceRead(role, p)
}

func AllowsResourceRead(role portainer.Role, resource string) bool {
	if role.ID == 0 {
		return false
	}
	if !authorization.Restricted(role.ID) {
		return true
	}
	p := strings.TrimRight(strings.ToLower(strings.SplitN(resource, "?", 2)[0]), "/")
	if sensitiveRead.MatchString(p) {
		return false
	}
	if !logRead.MatchString(p) {
		return true
	}
	switch {
	case strings.HasSuffix(p, "/log") && strings.Contains(p, "/pods/"):
		return role.Authorizations[authorization.KubernetesLogs]
	case strings.HasSuffix(p, "/logs") && strings.Contains(p, "/containers/"):
		return role.Authorizations[portainer.OperationDockerContainerLogs]
	case strings.HasSuffix(p, "/logs") && strings.Contains(p, "/services/"):
		return role.Authorizations[portainer.OperationDockerServiceLogs]
	case strings.HasSuffix(p, "/logs") && strings.Contains(p, "/tasks/"):
		return role.Authorizations[portainer.OperationDockerTaskLogs]
	}
	return false
}
