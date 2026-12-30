package endpointproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/stretchr/testify/require"
)

func TestPageValidatesRouteParameters(t *testing.T) {
	for _, query := range []string{
		"view=kubernetes.unknown",
		"view=kubernetes.cluster&path=https://example.invalid",
		"view=kubernetes.applications.new&name=ignored",
		"view=kubernetes.resourcePools.resourcePool&id=..%2fother",
		"view=kubernetes.registries.access&id=bad",
		"view=kubernetes.volumes.volume&namespace=team",
		"view=kubernetes.helm&namespace=team&name=test&name=other",
		"view=kubernetes.deploy&templateId=1%3Ftest",
	} {
		q, _ := url.ParseQuery(query)
		if validPageParams(q) {
			t.Errorf("accepted unexpected request %s", query)
		}
	}
}

func TestPageProjectsConfigurationLists(t *testing.T) {
	raw := json.RawMessage(`{"items":[{"metadata":{"name":"public","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"sensitive"},"labels":{"private":"sensitive"}},"data":{"token":"sensitive"},"binaryData":{"file":"sensitive"},"stringData":{"input":"sensitive"}}]}`)
	for _, keys := range []bool{false, true} {
		result, err := projectConfigurations(raw, keys)
		if err != nil || strings.Contains(string(result), "sensitive") || strings.Contains(string(result), "token") != keys || !strings.Contains(string(result), "public") {
			t.Fatalf("invalid projection (keys=%t): %v %s", keys, err, result)
		}
	}
}

func testPage(t *testing.T, q url.Values) *kubePage {
	t.Helper()
	req := httptest.NewRequest("GET", "/page?"+q.Encode(), nil)
	req.Header.Set("Authorization", "Bearer fixture")
	req.Header.Set("X-Unrelated", "must-not-forward")
	req = req.WithContext(security.StoreTokenData(req, &portainer.TokenData{ID: 7, Role: portainer.StandardUserRole}))
	ctx := &dashboardContext{}
	ctx.Endpoint.ID = 29
	ctx.User.Role = portainer.StandardUserRole
	ctx.Endpoint.Type = portainer.AgentOnKubernetesEnvironment
	ctx.Endpoint.Kubernetes.Configuration.UseServerMetrics = true
	remaining := int64(maxOverviewBytes)
	reader := kubeOverviewReader{remaining: &remaining, prefix: "/kubernetes", proxy: &httputil.ReverseProxy{Director: func(*http.Request) {}, Transport: overviewTestTransport(func(r *http.Request) (*http.Response, error) {
		token, err := security.RetrieveTokenData(r)
		if err != nil || token.ID != 7 || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/kubernetes/") {
			return nil, errors.New("incorrect upstream context")
		}
		code, body := 200, `{"items":[]}`
		switch r.URL.Path {
		case "/kubernetes/api/v1/namespaces":
			body = `{"items":[{"metadata":{"name":"team"}},{"metadata":{"name":"hidden"}}]}`
		case "/kubernetes/api/v1/namespaces/team/status":
			body = `{"metadata":{"name":"team"}}`
		case "/kubernetes/api/v1/namespaces/hidden/status":
			code = 403
		case "/kubernetes/api/v1/namespaces/team/pods/test":
			body = `{"spec":{"nodeName":"worker"}}`
		case "/kubernetes/apis/apps/v1/namespaces/team/deployments/test":
			body = `{"metadata":{"labels":{"io.portainer.kubernetes.application.stackid":"42"}}}`
		case "/kubernetes/api/v1/namespaces/team/pods/test/log":
			body = "one\ntwo"
		case "/kubernetes/api/v1/namespaces/team/resourcequotas/portainer-rq-team":
			code = 404
		default:
			if strings.Contains(r.URL.Path, "hidden") {
				return nil, errors.New("unexpected read of inaccessible namespace")
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("X-Unrelated") != "" || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/api/") {
			t.Errorf("unexpected local request %s", r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/endpoints/29/kubernetes/helm/repositories":
			io.WriteString(w, `{"GlobalRepository":"https://charts.example.test","UserRepositories":[]}`)
		case "/api/stacks/42/file":
			w.WriteHeader(403)
			io.WriteString(w, `{"details":"private"}`)
		default:
			io.WriteString(w, `[]`)
		}
	})
	return newKubePage(ctx, req, api, reader)
}

func TestKubernetesPagePlans(t *testing.T) {
	for view, params := range pageParams {
		t.Run(view, func(t *testing.T) {
			q := url.Values{"view": {view}}
			for _, k := range strings.Fields(params) {
				q.Set(k, "test")
			}
			if q.Has("namespace") {
				q.Set("namespace", "team")
			}
			if q.Has("id") {
				q.Set("id", "1")
				if strings.Contains(view, "resourcePools") {
					q.Set("id", "team")
				}
			}
			if !validPageParams(q) {
				t.Fatal("valid route params rejected")
			}
			p := testPage(t, q)
			if err := p.load(p.request.Context()); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(p.pageResult)
			if err != nil || len(p.Responses) == 0 || strings.Contains(string(b), "hidden") || strings.Contains(string(b), "private") {
				t.Fatalf("invalid page response: %v", err)
			}
			if view == "kubernetes.resourcePools.resourcePool.access" {
				require.Contains(t, p.Responses, "roles")
				require.Contains(t, p.Responses, "kubernetes/29/namespaces/team/access")
				require.NotContains(t, p.Responses, "endpoints/29/kubernetes/api/v1/namespaces/portainer/configmaps/portainer-config")
			}
			want := map[string]string{
				"kubernetes.applications.application":       "stacks/42/file",
				"kubernetes.applications.application.stats": "endpoints/29/kubernetes/api/v1/nodes/worker",
				"kubernetes.templates.helm":                 "templates/helm?repo=https%3A%2F%2Fcharts.example.test",
				"kubernetes.applications.application.logs":  "endpoints/29/kubernetes/api/v1/namespaces/team/pods/test/log?container=test",
				"kubernetes.resourcePools":                  "endpoints/29/kubernetes/api/v1/namespaces/team/resourcequotas/portainer-rq-team",
			}[view]
			if want != "" {
				result, ok := p.Responses[want]
				if !ok {
					t.Fatalf("missing related read %s", want)
				}
				if want == "stacks/42/file" && result.Status != 403 {
					t.Fatal("lost access denial")
				}
				if view == "kubernetes.resourcePools" && result.Status != 404 {
					t.Fatal("lost optional resource status")
				}
			}
		})
	}
}

func TestPageRejectsHiddenNamespaceAndHonorsBudget(t *testing.T) {
	p := testPage(t, url.Values{"view": {"kubernetes.volumes.volume"}, "namespace": {"hidden"}, "name": {"claim"}})
	if !errors.Is(p.load(p.request.Context()), errPageForbidden) {
		t.Fatal("did not reject inaccessible namespace")
	}
	p = testPage(t, url.Values{"view": {"kubernetes.volumes"}})
	*p.reader.remaining = 1
	if p.load(p.request.Context()) == nil {
		t.Fatal("read beyond budget")
	}
	ctx, cancel := context.WithCancel(p.request.Context())
	cancel()
	if parallelOverviewQueries(ctx, 0, func(context.Context, int) error { return nil }) == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestPageRespectsRestrictedReads(t *testing.T) {
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	b := security.NewRequestBouncer(store, nil, nil)
	ep := &portainer.Endpoint{ID: 29, GroupID: 1, UserAccessPolicies: portainer.UserAccessPolicies{7: {RoleID: authorization.ReadOnly}}}
	p := testPage(t, url.Values{})
	require.NoError(t, b.AuthorizedEndpointOperation(p.request, ep))
	p.logs("team", "test", "web")
	p.kube(core + "/namespaces/team/secrets/private")
	require.NoError(t, p.run(p.request.Context()))
	require.Len(t, p.Responses, 2)
	for _, res := range p.Responses {
		require.Equal(t, 403, res.Status)
		require.Nil(t, res.Text)
	}
}
