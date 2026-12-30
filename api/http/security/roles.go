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
	endpoint portainer.EndpointID
	role     portainer.RoleID
}

func EnvironmentRole(ctx context.Context, id portainer.EndpointID) portainer.RoleID {
	grant, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	if !ok || grant.endpoint != id {
		return 0
	}
	return grant.role
}

var (
	containerOperation = regexp.MustCompile("^/(agent/)?docker/(v[0-9]+[.][0-9]+/)?containers/[a-zA-Z0-9_][a-zA-Z0-9_.-]*/(start|stop|restart|pause|unpause)$")
	scaleOperation     = regexp.MustCompile("^/kubernetes/apis/apps/v1/namespaces/[a-z0-9-]+/(deployments|statefulsets|replicasets)/[a-z0-9.-]+/scale$")
	sensitiveRead      = regexp.MustCompile("(^|/)(exec|attach|portforward|proxy|redirect|secrets|archive|export|browse|unlockkey|join-token|file|websocket|credentials|token|shell|kubernetes-shell)(/|$)|/images/([^/]+/)?get$|/containers/[^/]+/attach[.]ws$")
	logRead            = regexp.MustCompile("(^|/)(log|logs)(/|$)")
)

func permits(role portainer.RoleID, id portainer.EndpointID, r *http.Request) bool {
	if role == 0 {
		return false
	}
	if role == authorization.EnvironmentAdmin {
		return true
	}
	// Native Kubernetes namespace administration is an environment-admin operation.
	if strings.HasPrefix(r.URL.Path, "/kubernetes/") && r.Method != http.MethodGet {
		return false
	}
	if role == authorization.Standard {
		return true
	}
	if role != authorization.Operator && role != authorization.Helpdesk && role != authorization.ReadOnly {
		return false
	}

	p := r.URL.Path
	if strings.ContainsAny(p, "%\\") || path.Clean(p) != strings.TrimSuffix(p, "/") ||
		r.Header.Get("Upgrade") != "" || r.Header.Get("X-HTTP-Method-Override") != "" {
		return false
	}
	prefix := "/" + strconv.Itoa(int(id))
	if strings.HasPrefix(p, prefix+"/") {
		target := strings.TrimPrefix(p, prefix)
		if role == authorization.Operator {
			if r.Method == http.MethodPost && containerOperation.MatchString(target) && r.ContentLength == 0 {
				return true
			}
			if (r.Method == http.MethodPut || r.Method == http.MethodPatch) && scaleOperation.MatchString(target) {
				return true
			}
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return AllowsResourceRead(role, p)
}

// The page aggregator also performs reads directly through the Kubernetes transport.
func AllowsResourceRead(role portainer.RoleID, resource string) bool {
	if !authorization.Restricted(role) {
		return true
	}
	p := strings.TrimRight(strings.ToLower(strings.SplitN(resource, "?", 2)[0]), "/")
	return !sensitiveRead.MatchString(p) && (role != authorization.ReadOnly || !logRead.MatchString(p))
}
