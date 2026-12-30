package endpointproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/internal/endpointutils"
)

const (
	core        = "/api/v1"
	metrics     = "/apis/metrics.k8s.io/v1beta1"
	storage     = "/apis/storage.k8s.io/v1/storageclasses"
	ingress     = "/apis/networking.k8s.io/v1"
	apps        = "/apis/apps/v1"
	autoscaling = "/apis/autoscaling/v1"
)

var (
	pageName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	pageID   = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	// Only these routes and parameters can select a read plan. No client-supplied paths.
	pageParams = map[string]string{
		"kubernetes.resourcePools":                     "",
		"kubernetes.resourcePools.new":                 "",
		"kubernetes.resourcePools.resourcePool":        "id",
		"kubernetes.resourcePools.resourcePool.access": "id",
		"kubernetes.applications.new":                  "",
		"kubernetes.applications.application":          "namespace name",
		"kubernetes.applications.application.edit":     "namespace name",
		"kubernetes.applications.application.console":  "namespace name pod container",
		"kubernetes.applications.application.logs":     "namespace name pod container",
		"kubernetes.applications.application.stats":    "namespace name pod container",
		"kubernetes.stacks.stack.logs":                 "namespace name",
		"kubernetes.configurations":                    "",
		"kubernetes.configurations.new":                "",
		"kubernetes.configurations.configuration":      "namespace name",
		"kubernetes.cluster":                           "",
		"kubernetes.cluster.node":                      "name",
		"kubernetes.cluster.node.stats":                "name",
		"kubernetes.volumes":                           "",
		"kubernetes.volumes.volume":                    "namespace name",
		"kubernetes.registries":                        "",
		"kubernetes.registries.access":                 "id",
		"kubernetes.templates.custom":                  "",
		"kubernetes.templates.custom.new":              "",
		"kubernetes.templates.custom.edit":             "id",
		"kubernetes.templates.helm":                    "",
		"kubernetes.helm":                              "namespace name",
		"kubernetes.deploy":                            "",
		"portainer.k8sendpoint.kubernetesConfig":       "",
	}
)

func validPageParams(q url.Values) bool {
	view := q.Get("view")
	params, ok := pageParams[view]
	if !ok {
		return false
	}
	allowed := map[string]bool{"view": true}
	if view == "kubernetes.deploy" {
		allowed["templateId"] = true
	}
	for _, k := range strings.Fields(params) {
		allowed[k] = true
		v := q.Get(k)
		if len(v) > 253 || !pageName.MatchString(v) {
			return false
		}
		if k == "id" && !strings.HasPrefix(view, "kubernetes.resourcePools.") && !pageID.MatchString(v) {
			return false
		}
	}
	for key, vals := range q {
		if !allowed[key] || len(vals) != 1 {
			return false
		}
	}
	return q.Get("templateId") == "" || pageID.MatchString(q.Get("templateId"))
}

type pageResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
	Text   *string         `json:"text,omitempty"`
}
type pageResult struct {
	Context       *dashboardContext       `json:"context"`
	NamespaceList []namespaceSummary      `json:"namespaceList"`
	Responses     map[string]pageResponse `json:"responses"`
}
type pageRead struct {
	path  string
	local bool
	// Use partial metadata for configuration lists, except when the app form needs key names.
	configList bool
	keys       bool
	log        bool
}
type kubePage struct {
	pageResult
	reader   kubeOverviewReader
	api      http.Handler
	request  *http.Request
	endpoint string
	base     string
	admin    bool
	params   url.Values
	reads    map[string]pageRead
}

func (handler *Handler) kubernetesPage(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	w.Header().Set("Cache-Control", "no-store")
	endpoint, handlerErr := handler.authorizedKubernetesEndpoint(r)
	if handlerErr != nil {
		return handlerErr
	}
	params := r.URL.Query()
	if !endpointutils.IsKubernetesEndpoint(endpoint) || !validPageParams(params) {
		return &httperror.HandlerError{http.StatusBadRequest, "Invalid Kubernetes page", nil}
	}
	select {
	case handler.overviewSlots <- struct{}{}:
		defer func() { <-handler.overviewSlots }()
	default:
		w.Header().Set("Retry-After", "2")
		return &httperror.HandlerError{http.StatusServiceUnavailable, "Kubernetes page service is busy", nil}
	}
	data, handlerErr := handler.dashboardContext(r, endpoint)
	if handlerErr != nil {
		return handlerErr
	}
	if endpoint.Type == portainer.EdgeAgentOnKubernetesEnvironment && endpoint.EdgeID == "" {
		return response.JSON(w, pageResult{Context: data})
	}
	upstream, handlerErr := handler.kubernetesProxy(endpoint)
	if handlerErr != nil {
		return handlerErr
	}
	proxy, ok := upstream.(*httputil.ReverseProxy)
	if !ok {
		return &httperror.HandlerError{http.StatusInternalServerError, "Unexpected Kubernetes proxy type", nil}
	}
	remaining := int64(maxOverviewBytes)
	reader := kubeOverviewReader{proxy: proxy, remaining: &remaining}
	if endpoint.Type != portainer.KubernetesLocalEnvironment {
		reader.prefix = "/kubernetes"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	p := newKubePage(data, r, handler.PageAPI, reader)
	if err := p.load(ctx); err != nil {
		if errors.Is(err, errPageForbidden) {
			return &httperror.HandlerError{http.StatusForbidden, "Access denied to Kubernetes namespace", nil}
		}
		return overviewError(err)
	}
	return response.JSON(w, p.pageResult)
}

var errPageForbidden = errors.New("namespace is not visible")

func newKubePage(data *dashboardContext, r *http.Request, api http.Handler, reader kubeOverviewReader) *kubePage {
	endpoint := fmt.Sprintf("endpoints/%d", data.Endpoint.ID)
	return &kubePage{
		pageResult: pageResult{Context: data, Responses: make(map[string]pageResponse)},
		reader:     reader, api: api, request: r, endpoint: endpoint, base: endpoint + "/kubernetes",
		admin: data.User.Role == portainer.AdministratorRole, params: r.URL.Query(), reads: make(map[string]pageRead),
	}
}

func (p *kubePage) kube(paths ...string) {
	for _, path := range paths {
		p.reads[p.base+path] = pageRead{path: path}
	}
}
func (p *kubePage) local(paths ...string) {
	for _, path := range paths {
		p.reads[path] = pageRead{path: path, local: true}
	}
}
func nsPath(ns string) string { return "/namespaces/" + ns }
func (p *kubePage) workloads(ns string) {
	n := nsPath(ns)
	p.kube(apps+n+"/deployments", apps+n+"/daemonsets", apps+n+"/statefulsets", core+n+"/pods", core+n+"/services", ingress+n+"/ingresses", autoscaling+n+"/horizontalpodautoscalers")
}
func (p *kubePage) configs(ns string, keys bool) {
	for _, kind := range []string{"configmaps", "secrets"} {
		path := core + nsPath(ns) + "/" + kind
		p.reads[p.base+path] = pageRead{path: path, configList: true, keys: keys}
	}
}
func (p *kubePage) quotas() {
	for _, ns := range p.NamespaceList {
		p.kube(core + nsPath(ns.Name) + "/resourcequotas/portainer-rq-" + ns.Name)
	}
}
func (p *kubePage) defaultNamespace() string {
	first := ""
	for _, ns := range p.NamespaceList {
		if !ns.IsSystem && (first == "" || ns.Name == "default") {
			first = ns.Name
		}
	}
	return first
}

func (p *kubePage) load(ctx context.Context) error {
	view := p.params.Get("view")
	ns, name, id := p.params.Get("namespace"), p.params.Get("name"), p.params.Get("id")
	if strings.HasPrefix(view, "kubernetes.resourcePools.resourcePool") {
		ns = id
	}
	// Portainer-only screens do not require a cluster-wide namespace scan.
	switch view {
	case "portainer.k8sendpoint.kubernetesConfig":
		p.local(p.endpoint)
		p.kube(storage)
	case "kubernetes.registries":
		p.local(p.endpoint + "/registries")
	case "kubernetes.templates.custom", "kubernetes.templates.custom.new", "kubernetes.templates.custom.edit":
		if view == "kubernetes.templates.custom.edit" {
			p.local("custom_templates", "custom_templates/"+id, "custom_templates/"+id+"/file")
		} else {
			p.local("custom_templates?type=3")
		}
		if view != "kubernetes.templates.custom" {
			p.local("teams")
			if p.admin || view == "kubernetes.templates.custom.edit" {
				p.local("users")
			}
		}
	default:
		if err := p.namespaces(ctx, ns); err != nil {
			return err
		}
		if err := p.plan(view, ns, name, id); err != nil {
			return err
		}
	}
	if err := p.run(ctx); err != nil {
		return err
	}
	if err := p.related(view, ns, name); err != nil {
		return err
	}
	return p.run(ctx)
}

func (p *kubePage) namespaces(ctx context.Context, requested string) error {
	list, err := p.reader.visibleNamespaces(ctx, p.admin)
	if err != nil {
		return err
	}
	allowed := requested == ""
	items := make([]json.RawMessage, 0, len(list))
	for _, ns := range list {
		if !pageName.MatchString(ns.Name) || len(ns.Name) > 63 {
			return errors.New("Invalid namespace in cluster response")
		}
		allowed = allowed || ns.Name == requested
		p.NamespaceList = append(p.NamespaceList, namespaceSummary{ns.Name, isOverviewSystemNamespace(ns)})
		ns.Kind, ns.APIVersion = "Namespace", "v1"
		raw, err := json.Marshal(ns)
		if err != nil {
			return err
		}
		items = append(items, raw)
		// The client looks up status after listing namespaces. Only include those
		// for which that lookup was authorized.
		key := p.base + core + nsPath(ns.Name)
		p.Responses[key+"/status"] = pageResponse{Status: 200, Body: raw}
	}
	if !allowed {
		return errPageForbidden
	}
	raw, err := json.Marshal(map[string]interface{}{"items": items})
	if err != nil {
		return err
	}
	p.Responses[p.base+core+"/namespaces"] = pageResponse{Status: 200, Body: raw}
	return nil
}

func (p *kubePage) plan(view, ns, name, id string) error {
	n := nsPath(ns)
	config := p.Context.Endpoint.Kubernetes.Configuration
	registries := p.endpoint + "/registries"
	nodes := core + "/nodes"
	switch view {
	case "kubernetes.resourcePools":
		p.quotas()
	case "kubernetes.resourcePools.new":
		p.quotas()
		p.kube(nodes)
		if len(config.IngressClasses) > 0 {
			p.kube(ingress + "/ingresses")
		}
		p.local(registries)
	case "kubernetes.resourcePools.resourcePool":
		p.quotas()
		p.kube(nodes, core+n+"/events")
		p.workloads(ns)
		if config.UseServerMetrics {
			p.kube(metrics + n + "/pods")
		}
		if !p.admin {
			registries += "?namespace=" + ns
		}
		p.local(registries)
	case "kubernetes.resourcePools.resourcePool.access":
		p.kube(core+n, core+n+"/resourcequotas/portainer-rq-"+ns)
		p.local(p.endpoint, fmt.Sprintf("endpoint_groups/%d", p.Context.Endpoint.GroupID), "users", "teams", "roles", fmt.Sprintf("kubernetes/%d/namespaces/%s/access", p.Context.Endpoint.ID, ns))
	case "kubernetes.applications.new", "kubernetes.applications.application.edit":
		p.quotas()
		p.kube(nodes)
		p.local(fmt.Sprintf("kubernetes/%d/nodes_limits", p.Context.Endpoint.ID))
		if ns == "" {
			ns = p.defaultNamespace()
		}
		if ns != "" {
			p.kube(core+nsPath(ns), core+nsPath(ns)+"/persistentvolumeclaims")
			p.configs(ns, true)
			p.workloads(ns)
			p.local(registries + "?namespace=" + ns)
			if view == "kubernetes.applications.application.edit" {
				p.application(ns, name)
			}
		}
	case "kubernetes.applications.application", "kubernetes.applications.application.console", "kubernetes.applications.application.logs":
		p.application(ns, name)
		if view == "kubernetes.applications.application" {
			p.kube(nodes, core+n+"/events")
		}
		if view == "kubernetes.applications.application.logs" {
			p.logs(ns, p.params.Get("pod"), p.params.Get("container"))
		}
	case "kubernetes.applications.application.stats":
		path := n + "/pods/" + p.params.Get("pod")
		p.kube(metrics+path, core+path)
	case "kubernetes.stacks.stack.logs":
		p.workloads(ns)
	case "kubernetes.configurations", "kubernetes.configurations.new", "kubernetes.configurations.configuration":
		if view != "kubernetes.configurations" {
			p.quotas()
		}
		for _, item := range p.NamespaceList {
			p.configs(item.Name, false)
			if view == "kubernetes.configurations" {
				p.workloads(item.Name)
			}
		}
		if ns != "" {
			p.kube(core+n+"/configmaps/"+name, core+n+"/secrets/"+name, core+n+"/events")
			p.workloads(ns)
		}
	case "kubernetes.cluster", "kubernetes.cluster.node":
		p.kube(nodes)
		if p.admin || name != "" {
			p.kube(core + "/endpoints")
			for _, item := range p.NamespaceList {
				p.workloads(item.Name)
			}
		}
		if name != "" {
			p.kube(core + "/events")
		}
		if p.admin && config.UseServerMetrics {
			path := metrics + "/nodes"
			if name != "" {
				path += "/" + name
			}
			p.kube(path)
		}
	case "kubernetes.cluster.node.stats":
		p.kube(metrics+"/nodes/"+name, nodes+"/"+name)
	case "kubernetes.volumes":
		p.quotas()
		p.kube(storage)
		for _, item := range p.NamespaceList {
			p.workloads(item.Name)
			p.kube(core + nsPath(item.Name) + "/persistentvolumeclaims")
		}
	case "kubernetes.volumes.volume":
		p.kube(core+n, core+n+"/resourcequotas/portainer-rq-"+ns, core+n+"/persistentvolumeclaims/"+name, core+n+"/events")
		p.workloads(ns)
	case "kubernetes.registries.access":
		p.quotas()
		p.local("registries/" + id + "?endpointId=" + strconv.Itoa(int(p.Context.Endpoint.ID)))
	case "kubernetes.templates.helm":
		p.quotas()
		p.local(p.base + "/helm/repositories")
	case "kubernetes.helm":
		p.local(p.base + "/helm?namespace=" + ns + "&selector=name%3D" + name)
	case "kubernetes.deploy":
		p.quotas()
		p.local("custom_templates?type=3")
		if template := p.params.Get("templateId"); template != "" {
			p.local("custom_templates/" + template + "/file")
		}
	default:
		return errors.New("Unknown Kubernetes page")
	}
	return nil
}
