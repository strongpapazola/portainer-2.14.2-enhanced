package endpointproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
)

// Portainer reads re-enter their normal authenticated handlers. Only the server
// builds these relative paths, and no caller headers other than credentials are forwarded.
type pageWriter struct {
	buffer    bytes.Buffer
	header    http.Header
	status    int
	remaining *int64
	err       error
}

func (w *pageWriter) Header() http.Header  { return w.header }
func (w *pageWriter) WriteHeader(code int) { w.status = code }
func (w *pageWriter) Write(b []byte) (int, error) {
	if w.buffer.Len()+len(b) > maxOverviewListBytes || atomic.AddInt64(w.remaining, -int64(len(b))) < 0 {
		w.err = errors.New("Portainer response exceeds page budget")
		return 0, w.err
	}
	return w.buffer.Write(b)
}

func (p *kubePage) localRead(ctx context.Context, path string) (pageResponse, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "/api/"+path, nil)
	if err != nil {
		return pageResponse{}, err
	}
	r.RemoteAddr = p.request.RemoteAddr
	for _, key := range []string{"Authorization", "X-API-Key"} {
		if value := p.request.Header.Get(key); value != "" {
			r.Header.Set(key, value)
		}
	}
	w := &pageWriter{header: make(http.Header), status: 200, remaining: p.reader.remaining}
	p.api.ServeHTTP(w, r)
	if w.err != nil {
		return pageResponse{}, w.err
	}
	if w.status != 200 || !json.Valid(w.buffer.Bytes()) {
		return failedRead(w.status), nil
	}
	return pageResponse{Status: 200, Body: w.buffer.Bytes()}, nil
}

func failedRead(status int) pageResponse {
	if status < 400 || status > 599 {
		status = 502
	}
	return pageResponse{Status: status, Body: json.RawMessage(`{"message":"Unable to read Kubernetes page resource"}`)}
}

func (p *kubePage) run(ctx context.Context) error {
	reads := p.reads
	p.reads = make(map[string]pageRead)
	if len(reads)+len(p.Responses) > 8192 {
		return errors.New("Too many Kubernetes page resources")
	}
	keys := make([]string, 0, len(reads))
	for key := range reads {
		keys = append(keys, key)
	}

	results := make([]pageResponse, len(keys))
	err := parallelOverviewQueries(ctx, len(keys), func(ctx context.Context, i int) error {
		read := reads[keys[i]]
		var err error
		switch {
		case read.configList && security.RestrictedSecretList(ctx, read.path):
			results[i] = pageResponse{Status: 200, Body: json.RawMessage(`{"items":[]}`)}
		case !read.local && !security.AllowsPageRead(ctx, read.path, read.configList):
			results[i] = failedRead(http.StatusForbidden)
		case read.local:
			results[i], err = p.localRead(ctx, read.path)
		case read.log:
			results[i], err = p.readLog(ctx, read.path)
		default:
			results[i], err = p.resource(ctx, read)
		}
		return err
	})
	if err != nil {
		return err
	}
	for i, key := range keys {
		p.Responses[key] = results[i]
	}
	return nil
}

func (p *kubePage) resource(ctx context.Context, read pageRead) (pageResponse, error) {
	var raw json.RawMessage
	accept := kubeJSON
	if read.configList && !read.keys {
		accept = kubeMetadata
	}
	status, err := p.reader.get(ctx, read.path, accept, &raw)
	if err != nil {
		if status >= 400 {
			return failedRead(status), nil
		}
		return pageResponse{}, err
	}
	if read.configList {
		raw, err = projectConfigurations(raw, read.keys)
		if err != nil {
			return pageResponse{}, err
		}
	}
	return pageResponse{Status: 200, Body: raw}, nil
}

// Never expose configuration values in lists, including when a cluster
// ignores the PartialObjectMetadataList media type. Forms use key names.
func projectConfigurations(raw json.RawMessage, keys bool) (json.RawMessage, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Namespace   string            `json:"namespace"`
				UID         string            `json:"uid"`
				Created     string            `json:"creationTimestamp"`
				Labels      map[string]string `json:"labels,omitempty"`
				Annotations map[string]string `json:"annotations,omitempty"`
			} `json:"metadata"`
			Data   map[string]json.RawMessage `json:"data,omitempty"`
			Binary map[string]json.RawMessage `json:"binaryData,omitempty"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	const owner = "io.portainer.kubernetes.configuration.owner"
	const registry = "portainer.io/registry.id"
	for i := range list.Items {
		item := &list.Items[i]
		m := &item.Metadata
		label, reg := m.Labels[owner], m.Annotations[registry]
		m.Labels, m.Annotations = nil, nil
		if label != "" {
			m.Labels = map[string]string{owner: label}
		}
		if reg != "" {
			m.Annotations = map[string]string{registry: "true"}
		}
		if !keys {
			item.Data, item.Binary = nil, nil
		} else {
			for k := range item.Data {
				item.Data[k] = json.RawMessage(`""`)
			}
			for k := range item.Binary {
				item.Binary[k] = json.RawMessage(`""`)
			}
		}
	}
	return json.Marshal(list)
}

func (p *kubePage) application(ns, name string) {
	n := nsPath(ns)
	for _, kind := range []string{"deployments", "daemonsets", "statefulsets"} {
		p.kube(apps + n + "/" + kind + "/" + name)
	}
	p.kube(core+n+"/pods/"+name, core+n+"/pods", core+n+"/services", ingress+n+"/ingresses", autoscaling+n+"/horizontalpodautoscalers",
		apps+n+"/replicasets", apps+n+"/controllerrevisions")
}

func (p *kubePage) logs(ns, pod, container string) {
	path := core + nsPath(ns) + "/pods/" + pod + "/log?container=" + url.QueryEscape(container)
	p.reads[p.base+path] = pageRead{path: path, log: true}
}
func (p *kubePage) readLog(ctx context.Context, path string) (pageResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.reader.prefix+path, nil)
	if err != nil {
		return pageResponse{}, err
	}
	req.Header.Set("Accept", "text/plain")
	p.reader.proxy.Director(req)
	res, err := p.reader.proxy.Transport.RoundTrip(req)
	if err != nil {
		return pageResponse{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return failedRead(res.StatusCode), nil
	}
	data, err := io.ReadAll(io.LimitReader(overviewBudgetReader{Reader: res.Body, remaining: p.reader.remaining}, maxOverviewListBytes+1))
	if err != nil {
		return pageResponse{}, err
	}
	if len(data) > maxOverviewListBytes {
		return failedRead(413), nil
	}
	text := string(data)
	return pageResponse{Status: 200, Text: &text}, nil
}

func (p *kubePage) related(view, ns, name string) error {
	n := nsPath(ns)
	if view == "kubernetes.applications.new" || view == "kubernetes.applications.application.edit" {
		scope := ns
		if scope == "" {
			scope = p.defaultNamespace()
		}
		if scope != "" {
			p.pullLimits(scope)
		}
	}
	switch view {
	case "kubernetes.applications.application.stats":
		var pod struct{ Spec struct{ NodeName string } }
		if json.Unmarshal(p.Responses[p.base+core+n+"/pods/"+p.params.Get("pod")].Body, &pod) == nil && pageName.MatchString(pod.Spec.NodeName) {
			p.kube(core + "/nodes/" + pod.Spec.NodeName)
		}
	case "kubernetes.applications.application", "kubernetes.applications.application.edit":
		for _, kind := range []string{apps + n + "/deployments/", apps + n + "/daemonsets/", apps + n + "/statefulsets/", core + n + "/pods/"} {
			result := p.Responses[p.base+kind+name]
			if result.Status != 200 {
				continue
			}
			var obj kubeObject
			if err := json.Unmarshal(result.Body, &obj); err != nil {
				return err
			}
			id := obj.Metadata.Labels["io.portainer.kubernetes.application.stackid"]
			if pageID.MatchString(id) {
				kind := obj.Metadata.Labels["io.portainer.kubernetes.application.kind"]
				if strings.HasSuffix(view, ".edit") && kind != "" {
					p.local("stacks/" + id)
				}
				if !strings.HasSuffix(view, ".edit") || kind == "content" || kind == "url" {
					p.local("stacks/" + id + "/file")
				}
			}
			break
		}
	case "kubernetes.templates.helm":
		var repos struct {
			GlobalRepository string
			UserRepositories []struct{ URL string }
		}
		result := p.Responses[p.base+"/helm/repositories"]
		if result.Status != 200 {
			return nil
		}
		if err := json.Unmarshal(result.Body, &repos); err != nil {
			return err
		}
		if len(repos.UserRepositories) > 32 {
			return errors.New("Too many Helm repositories")
		}
		urls := []string{repos.GlobalRepository}
		for _, repo := range repos.UserRepositories {
			urls = append(urls, repo.URL)
		}
		for _, repo := range urls {
			if repo != "" {
				p.local("templates/helm?repo=" + url.QueryEscape(strings.ToLower(repo)))
			}
		}
	case "kubernetes.stacks.stack.logs":
		return p.stackLogs(ns, name)
	}
	return nil
}

func (p *kubePage) stackLogs(ns, name string) error {
	const label = "io.portainer.kubernetes.application.stack"
	n := nsPath(ns)
	selectors := []map[string]string{}
	for _, kind := range []string{"deployments", "daemonsets", "statefulsets"} {
		var workloads struct{ Items []kubeObject }
		res := p.Responses[p.base+apps+n+"/"+kind]
		if res.Status != 200 {
			continue
		}
		if err := json.Unmarshal(res.Body, &workloads); err != nil {
			return err
		}
		for _, item := range workloads.Items {
			if item.Metadata.Labels[label] == name && item.Spec.Selector != nil && len(item.Spec.Selector.MatchLabels) > 0 {
				selectors = append(selectors, item.Spec.Selector.MatchLabels)
			}
		}
	}
	type container struct{ Name string }
	var pods struct {
		Items []struct {
			Metadata kubeObjectMetadata
			Spec     struct{ Containers, InitContainers []container }
		}
	}
	res := p.Responses[p.base+core+n+"/pods"]
	if res.Status != 200 {
		return nil
	}
	if err := json.Unmarshal(res.Body, &pods); err != nil {
		return err
	}
	for _, pod := range pods.Items {
		if pod.Metadata.Labels[label] != name && !matchesWorkload(pod.Metadata.Labels, selectors) {
			continue
		}
		for _, c := range append(pod.Spec.Containers, pod.Spec.InitContainers...) {
			if pageName.MatchString(pod.Metadata.Name) && pageName.MatchString(c.Name) {
				p.logs(ns, pod.Metadata.Name, c.Name)
			}
			if len(p.reads) > 256 {
				return errors.New("Too many stack log streams")
			}
		}
	}
	return nil
}

// Only check Docker Hub accounts already returned by the authenticated
// registry listing for this namespace. Never accept a registry ID from the form.
func (p *kubePage) pullLimits(ns string) {
	path := p.endpoint + "/dockerhub/"
	if p.Context.Endpoint.Type != portainer.KubernetesLocalEnvironment {
		path = p.endpoint + "/agent/kubernetes/v2/dockerhub/"
	}
	p.local(path + "0")
	list := p.Responses[p.endpoint+"/registries?namespace="+ns]
	var registries []struct {
		ID   int
		Type portainer.RegistryType
	}
	if list.Status != 200 || json.Unmarshal(list.Body, &registries) != nil {
		return
	}
	for _, registry := range registries {
		if registry.Type == portainer.DockerHubRegistry && registry.ID > 0 {
			p.local(path + strconv.Itoa(registry.ID))
		}
	}
}
