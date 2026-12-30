package endpointproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/endpointutils"
	"golang.org/x/sync/errgroup"
	v1 "k8s.io/api/core/v1"
)

const (
	kubeJSON             = "application/json"
	kubeMetadata         = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json;q=0.9"
	maxOverviewListBytes = 24 << 20
	maxOverviewBytes     = 64 << 20
)

type overviewResource struct {
	name     string
	api      string
	metadata bool
}

var overviewWorkloads = []overviewResource{
	{"deployments", "/apis/apps/v1", false},
	{"daemonsets", "/apis/apps/v1", false},
	{"statefulsets", "/apis/apps/v1", false},
	{"pods", "/api/v1", false},
	{"configmaps", "/api/v1", true},
	{"secrets", "/api/v1", true},
}

type kubeOverviewReader struct {
	proxy     *httputil.ReverseProxy
	prefix    string
	remaining *int64
}

type overviewBudgetReader struct {
	io.Reader
	remaining *int64
}

func (body overviewBudgetReader) Read(buffer []byte) (int, error) {
	if atomic.LoadInt64(body.remaining) < 0 {
		return 0, errors.New("Kubernetes overview exceeded its response budget")
	}
	n, err := body.Reader.Read(buffer)
	if atomic.AddInt64(body.remaining, -int64(n)) < 0 {
		return 0, errors.New("Kubernetes overview exceeded its response budget")
	}
	return n, err
}

type kubeObjectMetadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type kubeObject struct {
	Metadata kubeObjectMetadata `json:"metadata"`
	Spec     struct {
		Selector *struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"selector"`
	} `json:"spec"`
}

type namespaceSummary struct {
	Name     string `json:"Name"`
	IsSystem bool   `json:"IsSystem"`
}

type dashboardSummary struct {
	Namespaces     int                `json:"namespaces"`
	Applications   int                `json:"applications"`
	Configurations int                `json:"configurations"`
	Volumes        int                `json:"volumes"`
	NamespaceList  []namespaceSummary `json:"namespaceList"`
	Tags           []string           `json:"tags"`
	Context        *dashboardContext  `json:"context,omitempty"`
}

func (reader kubeOverviewReader) get(ctx context.Context, path, accept string, out interface{}) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reader.prefix+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", accept)
	reader.proxy.Director(req)
	// Keep the proxy's endpoint routing, TLS, and per-user Kubernetes service account.
	res, err := reader.proxy.Transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, fmt.Errorf("Kubernetes API GET %s returned HTTP %d", path, res.StatusCode)
	}
	body := &io.LimitedReader{R: res.Body, N: maxOverviewListBytes + 1}
	decoder := json.NewDecoder(overviewBudgetReader{Reader: body, remaining: reader.remaining})
	if err := decoder.Decode(out); err != nil {
		return res.StatusCode, err
	}
	if err := decoder.Decode(new(json.RawMessage)); body.N == 0 || err != io.EOF {
		return res.StatusCode, errors.New("Invalid or oversized Kubernetes list")
	}
	return res.StatusCode, nil
}

func (reader kubeOverviewReader) visibleNamespaces(ctx context.Context, isAdmin bool) ([]v1.Namespace, error) {
	var list v1.NamespaceList
	if _, err := reader.get(ctx, "/api/v1/namespaces", kubeJSON, &list); err != nil {
		return nil, err
	}
	if len(list.Items) > 4096 {
		return nil, errors.New("Too many Kubernetes namespaces")
	}
	visible := make([]v1.Namespace, len(list.Items))
	err := parallelOverviewQueries(ctx, len(list.Items), func(ctx context.Context, i int) error {
		ns := list.Items[i]
		if !isAdmin {
			if !security.NamespaceVisible(ctx, ns.Name) {
				return nil
			}
			// A user can list namespaces without having access to their resources.
			status, err := reader.get(ctx, "/api/v1/namespaces/"+url.PathEscape(ns.Name)+"/status", kubeJSON, &ns)
			if status == http.StatusForbidden || status == http.StatusNotFound {
				return nil
			}
			if err != nil {
				return err
			}
		}
		visible[i] = ns
		return nil
	})
	if err != nil {
		return nil, err
	}
	namespaces := make([]v1.Namespace, 0, len(visible))
	for _, ns := range visible {
		if ns.Name != "" {
			namespaces = append(namespaces, ns)
		}
	}
	return namespaces, nil
}

func (reader kubeOverviewReader) namespaces(ctx context.Context, isAdmin bool) ([]namespaceSummary, error) {
	namespaces, err := reader.visibleNamespaces(ctx, isAdmin)
	if err != nil {
		return nil, err
	}
	result := make([]namespaceSummary, 0, len(namespaces))
	for _, ns := range namespaces {
		result = append(result, namespaceSummary{ns.Name, isOverviewSystemNamespace(ns)})
	}
	return result, nil
}

func parallelOverviewQueries(ctx context.Context, count int, query func(context.Context, int) error) error {
	group, queryContext := errgroup.WithContext(ctx)
	slots := make(chan struct{}, 8)
schedule:
	for i := 0; i < count; i++ {
		select {
		case slots <- struct{}{}:
		case <-queryContext.Done():
			break schedule
		}
		index := i
		group.Go(func() error {
			defer func() { <-slots }()
			return query(queryContext, index)
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}

func (reader kubeOverviewReader) resources(ctx context.Context, scopes []string, resources []overviewResource, dashboard bool) (map[string][]json.RawMessage, error) {
	results := make([][]json.RawMessage, len(scopes)*len(resources))
	err := parallelOverviewQueries(ctx, len(results), func(ctx context.Context, i int) error {
		resource := resources[i%len(resources)]
		scope := scopes[i/len(resources)]
		path := resource.api
		if scope != "" && resource.name == "secrets" && security.RestrictedNamespace(ctx, scope) {
			return nil
		}
		if scope != "" {
			path += "/namespaces/" + url.PathEscape(scope)
		}
		path += "/" + resource.name
		accept := kubeJSON
		if resource.metadata || (dashboard && resource.name == "pods") {
			accept = kubeMetadata
		}
		var list struct {
			Items []json.RawMessage `json:"items"`
		}
		if _, err := reader.get(ctx, path, accept, &list); err != nil {
			return err
		}
		if resource.metadata {
			// Strip values even if the API server fell back to full objects.
			for i, raw := range list.Items {
				var object kubeObject
				if err := json.Unmarshal(raw, &object); err != nil {
					return err
				}
				object.Metadata.Labels = nil
				projected, err := json.Marshal(struct {
					Metadata kubeObjectMetadata `json:"metadata"`
				}{object.Metadata})
				if err != nil {
					return err
				}
				list.Items[i] = projected
			}
		}
		results[i] = list.Items
		return nil
	})
	if err != nil {
		return nil, err
	}

	byResource := make(map[string][]json.RawMessage, len(resources))
	for i, resource := range resources {
		byResource[resource.name] = []json.RawMessage{}
		for j := range scopes {
			byResource[resource.name] = append(byResource[resource.name], results[j*len(resources)+i]...)
		}
	}
	return byResource, nil
}

func dashboardCounts(namespaces []namespaceSummary, resources map[string][]json.RawMessage, isAdmin bool) (dashboardSummary, error) {
	result := dashboardSummary{
		Volumes:       len(resources["persistentvolumeclaims"]),
		NamespaceList: namespaces,
		Tags:          []string{},
	}
	for _, ns := range namespaces {
		if isAdmin || !ns.IsSystem {
			result.Namespaces++
		}
	}
	for _, name := range []string{"configmaps", "secrets"} {
		for _, raw := range resources[name] {
			var object kubeObject
			if err := json.Unmarshal(raw, &object); err != nil {
				return result, err
			}
			if isAdmin || !strings.HasPrefix(object.Metadata.Name, "default-token-") {
				result.Configurations++
			}
		}
	}

	selectors := make(map[string][]map[string]string)
	for _, name := range []string{"deployments", "daemonsets", "statefulsets"} {
		for _, raw := range resources[name] {
			var object kubeObject
			if err := json.Unmarshal(raw, &object); err != nil {
				return result, err
			}
			result.Applications++
			if object.Spec.Selector != nil && object.Spec.Selector.MatchLabels != nil {
				namespace := object.Metadata.Namespace
				selectors[namespace] = append(selectors[namespace], object.Spec.Selector.MatchLabels)
			}
		}
	}
	for _, raw := range resources["pods"] {
		var pod kubeObject
		if err := json.Unmarshal(raw, &pod); err != nil {
			return result, err
		}
		if !matchesWorkload(pod.Metadata.Labels, selectors[pod.Metadata.Namespace]) {
			result.Applications++
		}
	}
	return result, nil
}

func isOverviewSystemNamespace(ns v1.Namespace) bool {
	if label := ns.Labels["io.portainer.kubernetes.namespace.system"]; label != "" {
		return label == "true"
	}
	switch ns.Name {
	case "kube-system", "kube-public", "kube-node-lease", "portainer":
		return true
	}
	return false
}

func matchesWorkload(labels map[string]string, selectors []map[string]string) bool {
	for _, selector := range selectors {
		matches := labels != nil
		for key, value := range selector {
			actual, exists := labels[key]
			if !exists || actual != value {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func (handler *Handler) kubernetesDashboard(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return handler.kubernetesOverview(w, r, true)
}

func (handler *Handler) kubernetesApplications(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return handler.kubernetesOverview(w, r, false)
}

func (handler *Handler) kubernetesOverview(w http.ResponseWriter, r *http.Request, dashboard bool) *httperror.HandlerError {
	w.Header().Set("Cache-Control", "no-store")
	endpoint, handlerErr := handler.authorizedKubernetesEndpoint(r)
	if handlerErr != nil {
		return handlerErr
	}
	if !endpointutils.IsKubernetesEndpoint(endpoint) {
		return &httperror.HandlerError{http.StatusBadRequest, "Environment is not a Kubernetes environment", nil}
	}
	select {
	case handler.overviewSlots <- struct{}{}:
		defer func() { <-handler.overviewSlots }()
	default:
		w.Header().Set("Retry-After", "2")
		return &httperror.HandlerError{http.StatusServiceUnavailable, "Kubernetes overview is busy", nil}
	}
	var dashboardData *dashboardContext
	if r.URL.Query().Get("context") == "1" {
		dashboardData, handlerErr = handler.dashboardContext(r, endpoint)
		if handlerErr != nil {
			return handlerErr
		}
		if endpoint.Type == portainer.EdgeAgentOnKubernetesEnvironment && endpoint.EdgeID == "" {
			return response.JSON(w, dashboardSummary{Context: dashboardData})
		}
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
	token, err := security.RetrieveTokenData(r)
	if err != nil {
		return &httperror.HandlerError{http.StatusForbidden, "Permission denied to access environment", err}
	}
	isAdmin := token.Role == portainer.AdministratorRole
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	namespaces, err := reader.namespaces(ctx, isAdmin)
	if err != nil {
		return overviewError(err)
	}
	scopes := []string{""}
	if !isAdmin {
		scopes = make([]string, 0, len(namespaces))
		for _, ns := range namespaces {
			scopes = append(scopes, ns.Name)
		}
	}

	resources := append([]overviewResource{}, overviewWorkloads...)
	if dashboard {
		resources = append(resources, overviewResource{"persistentvolumeclaims", "/api/v1", true})
	} else {
		resources = append(resources, overviewResource{"services", "/api/v1", false},
			overviewResource{"ingresses", "/apis/networking.k8s.io/v1", false},
			overviewResource{"horizontalpodautoscalers", "/apis/autoscaling/v1", false})
	}
	data, err := reader.resources(ctx, scopes, resources, dashboard)
	if err != nil {
		return overviewError(err)
	}
	if !dashboard {
		return response.JSON(w, struct {
			Namespaces []namespaceSummary           `json:"namespaces"`
			Resources  map[string][]json.RawMessage `json:"resources"`
			Context    *dashboardContext            `json:"context,omitempty"`
		}{namespaces, data, dashboardData})
	}

	counts, err := dashboardCounts(namespaces, data, isAdmin)
	if err != nil {
		return overviewError(err)
	}
	counts.Context = dashboardData
	if len(endpoint.TagIDs) > 0 {
		tags, err := handler.DataStore.Tag().Tags()
		if err != nil {
			return &httperror.HandlerError{http.StatusInternalServerError, "Unable to retrieve tags from the database", err}
		}
		names := make(map[portainer.TagID]string, len(tags))
		for _, tag := range tags {
			names[tag.ID] = tag.Name
		}
		for _, id := range endpoint.TagIDs {
			if name := names[id]; name != "" {
				counts.Tags = append(counts.Tags, name)
			}
		}
	}
	return response.JSON(w, counts)
}

func overviewError(err error) *httperror.HandlerError {
	status := http.StatusBadGateway
	if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
	}
	return &httperror.HandlerError{status, "Unable to load Kubernetes data", err}
}
