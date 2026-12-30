package security

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/internal/authorization"
)

var (
	namespaced  = regexp.MustCompile("^/(?:api/v1|apis/[a-z0-9.-]+/[a-z0-9]+)/namespaces/([a-z0-9-]+)(?:/|$)")
	clusterRead = regexp.MustCompile("^/(?:version|api|api/v1|apis(?:/[a-z0-9.-]+(?:/[a-z0-9]+)?)?|openapi/v2|api/v1/nodes(?:/[a-z0-9.-]+)?|apis/metrics[.]k8s[.]io/v1beta1/nodes(?:/[a-z0-9.-]+)?|apis/storage[.]k8s[.]io/v1/storageclasses(?:/[a-z0-9.-]+)?)$")
	agentHub    = regexp.MustCompile("^/v2/dockerhub/[0-9]+$")
)

func needsNamespaceCheck(p string) bool {
	return strings.HasPrefix(p, "/stacks") || strings.HasPrefix(p, "/websocket/") || strings.HasPrefix(p, "/kubernetes/") || strings.Contains(p, "/kubernetes") || strings.HasSuffix(p, "/registries") || strings.Contains(p, "/docker") || strings.Contains(p, "/azure")
}

func (g environmentGrant) allowsKubernetes(r *http.Request, store dataservices.DataStore) bool {
	p := r.URL.Path
	if strings.ContainsAny(p, "%\\") || path.Clean(p) != strings.TrimSuffix(p, "/") || r.Header.Get("X-HTTP-Method-Override") != "" {
		return false
	}
	p = strings.TrimSuffix(p, "/")
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["namespace"]) > 1 || len(q["endpointId"]) > 1 ||
		(q.Has("endpointId") && q.Get("endpointId") != strconv.Itoa(int(g.endpoint))) {
		return false
	}
	// Target selection and impersonation must not override this grant.
	for key := range r.Header {
		if strings.HasPrefix(strings.ToLower(key), "impersonate-") || strings.EqualFold(key, portainer.PortainerAgentTargetHeader) {
			return false
		}
	}
	ns := q.Get("namespace")
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case strings.HasPrefix(p, "/websocket/"):
		// An unscoped kubectl shell could use the service account outside the Hub.
		return p == "/websocket/pod" && permits(g.namespaces[ns], g.endpoint, r)
	case p == "/stacks":
		// Creation checks the decoded namespace before deployment.
		return r.Method == http.MethodPost && !authorization.Restricted(g.role.ID)
	case strings.HasPrefix(p, "/stacks/"):
		n, err := strconv.Atoi(strings.Split(p, "/")[2])
		if err != nil {
			return false
		}
		stack, err := store.Stack().Stack(portainer.StackID(n))
		if err != nil || stack.EndpointID != g.endpoint || stack.Type != portainer.KubernetesStack {
			return false
		}
		return permits(g.namespaces[stack.Namespace], g.endpoint, r)
	case strings.HasPrefix(p, "/kubernetes/"):
		if strings.HasSuffix(p, "/nodes_limits") {
			return read
		}
		parts := strings.Split(p, "/")
		if len(parts) != 6 || parts[3] != "namespaces" || g.role.ID != authorization.EnvironmentAdmin {
			return false
		}
		return parts[5] == "system" && !authorization.Restricted(g.namespaces[parts[4]].ID)
	case strings.HasSuffix(p, "/registries") && strings.HasPrefix(p, "/endpoints/"):
		return read && (ns == "" || g.namespaces[ns].ID != 0)
	}
	prefix := "/" + strconv.Itoa(int(g.endpoint))
	if strings.HasPrefix(p, prefix+"/agent/kubernetes/") {
		// The agent prefix is stripped, so only allow the known agent-specific read.
		return read && agentHub.MatchString(strings.TrimPrefix(p, prefix+"/agent/kubernetes"))
	}
	prefix += "/kubernetes"
	if !strings.HasPrefix(p, prefix+"/") {
		return false
	}
	target := strings.TrimPrefix(p, prefix)
	switch target {
	case "/portainer/dashboard", "/portainer/page", "/portainer/applications", "/helm/repositories":
		return read || (target == "/helm/repositories" && r.Method == http.MethodPost)
	case "/api/v1/namespaces":
		return r.Method == http.MethodGet && !q.Has("watch") && r.Header.Get("Upgrade") == ""
	case "/helm":
		if r.Method == http.MethodPost {
			return true
		} // namespace is in the JSON body
	}
	if target == "/helm" || strings.HasPrefix(target, "/helm/") {
		if ns == "" {
			ns = "default"
		}
		return permits(g.namespaces[ns], g.endpoint, r)
	}
	if m := namespaced.FindStringSubmatch(target); m != nil {
		if q.Has("namespace") && ns != m[1] {
			return false
		}
		return permits(g.namespaces[m[1]], g.endpoint, r)
	}
	// Deny cross-namespace collections, proxy tunnels and unknown cluster APIs.
	return read && clusterRead.MatchString(target) && r.Header.Get("Upgrade") == ""
}

func NamespaceRoles(ctx context.Context, id portainer.EndpointID) map[string]portainer.Role {
	g, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	if !ok || g.endpoint != id {
		return nil
	}
	return g.namespaces
}

func NamespaceList(ctx context.Context, id portainer.EndpointID) []string {
	roles := NamespaceRoles(ctx, id)
	namespaces := make([]string, 0, len(roles))
	for namespace, role := range roles {
		if role.ID == 0 {
			continue
		}
		namespaces = append(namespaces, namespace)
	}
	return namespaces
}

func NamespaceVisible(ctx context.Context, ns string) bool {
	grant, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	return !ok || (grant.namespaces != nil && grant.namespaces[ns].ID != 0)
}

func RestrictedNamespace(ctx context.Context, ns string) bool {
	grant, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	return ok && authorization.Restricted(grant.namespaces[ns].ID)
}

// A projected list is sanitized by the Hub. Never grant the equivalent raw read.
func RestrictedSecretList(ctx context.Context, resource string) bool {
	m := namespaced.FindStringSubmatch(resource)
	return len(m) > 1 && strings.HasSuffix(resource, "/secrets") && RestrictedNamespace(ctx, m[1])
}

func AllowsPageRead(ctx context.Context, resource string, projected bool) bool {
	g, ok := ctx.Value(contextEnvironmentGrant).(environmentGrant)
	if !ok {
		return true
	}
	role := g.role
	p := strings.SplitN(resource, "?", 2)[0]
	if g.namespaces != nil {
		if m := namespaced.FindStringSubmatch(p); m != nil {
			role = g.namespaces[m[1]]
		} else if !clusterRead.MatchString(p) {
			return false
		}
	}
	return role.ID != 0 && (projected || AllowsResourceRead(role, resource))
}
