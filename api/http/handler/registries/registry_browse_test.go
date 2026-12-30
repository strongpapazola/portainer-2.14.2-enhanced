package registries

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type browseStore struct {
	testDataStore
}

func (browseStore) IsErrObjectNotFound(err error) bool { return err != nil }

func browseHandler(registry portainer.Registry) *Handler {
	h := newHandler(nil)
	h.initRouter(TestBouncer{})
	h.DataStore = browseStore{testDataStore{registry: &testRegistryService{
		getRegistry: func(id portainer.RegistryID) (*portainer.Registry, error) {
			if id != 7 {
				return nil, errors.New("internal-store-detail")
			}
			copy := registry
			return &copy, nil
		},
	}}}
	return h
}

func browseRequest(h http.Handler, admin bool, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/registries/"+path, nil)
	r.Header.Set("Authorization", "Bearer portainer-session")
	r = r.WithContext(security.StoreRestrictedRequestContext(r, &security.RestrictedRequestContext{IsAdmin: admin}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestBrowseAdminOnly(t *testing.T) {
	h := newHandler(nil) // No datastore. Access must fail before registry lookup.
	h.initRouter(TestBouncer{})
	for _, route := range []struct{ method, path string }{
		{"GET", "7/repositories"}, {"GET", "7/tags?repository=team/app"},
		{"GET", "7/manifest?repository=team/app&tag=v1"}, {"DELETE", "7/manifest"},
	} {
		assert.Equal(t, 403, browseRequest(h, false, route.method, route.path).Code)
	}
	h = browseHandler(portainer.Registry{Type: portainer.DockerHubRegistry})
	assert.Equal(t, 400, browseRequest(h, true, "GET", "7/repositories").Code)
	w := browseRequest(h, true, "GET", "8/repositories")
	assert.Equal(t, 404, w.Code)
	assert.NotContains(t, w.Body.String(), "internal-store-detail")
}

func TestBrowsePages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		assert.True(t, ok)
		assert.Equal(t, "reader", user)
		assert.Equal(t, "test-password", password)
		assert.Equal(t, "GET", r.Method)
		switch r.URL.Path {
		case "/prefix/v2/_catalog":
			assert.Equal(t, "3", r.URL.Query().Get("n"))
			assert.Equal(t, "alpha", r.URL.Query().Get("last"))
			io.WriteString(w, `{"repositories":["my/app","team/image","web"],"internal":"hidden"}`)
		case "/prefix/v2/team/image/tags/list":
			if r.URL.Query().Get("last") == "v1" {
				io.WriteString(w, `{"name":"team/image","tags":null}`)
				return
			}
			w.Header().Set("Link", `<https://untrusted.invalid/?last=wrong>; rel="next"`)
			io.WriteString(w, `{"name":"team/image","tags":["RC-1","v1"]}`)
		default:
			t.Errorf("unexpected registry path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL + "/prefix/", Authentication: true, Username: "reader", Password: "test-password"})
	for path, want := range map[string]string{
		"7/repositories?limit=2&last=alpha":      `{"items":["my/app","team/image"],"next":"team/image"}`,
		"7/tags?repository=team%2Fimage":         `{"items":["RC-1","v1"],"next":"v1"}`,
		"7/tags?repository=team%2Fimage&last=v1": `{"items":[],"next":""}`,
	} {
		w := browseRequest(h, true, "GET", path)
		require.Equal(t, 200, w.Code, w.Body.String())
		assert.JSONEq(t, want, w.Body.String())
	}
}

func TestBrowseInvalidInputNeverReachesRegistry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected registry request") }))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
	for _, path := range []string{
		"7/repositories?limit=0", "7/repositories?limit=101", "7/repositories?last=..", "7/repositories?limit=1&limit=2",
		"7/repositories?url=http://untrusted.invalid", "7/tags", "7/tags?repository=x%2F..%2Fy", "7/tags?repository=team//image",
		"7/tags?repository=%252F", "7/tags?repository=repo&last=a%2Fb", "7/manifest?repository=repo&tag=..",
		"7/manifest?repository=repo&tag=a%2fb", "7/manifest?repository=repo&tag=" + strings.Repeat("a", 129),
	} {
		assert.Equal(t, 400, browseRequest(h, true, "GET", path).Code, path)
	}
	for _, base := range []string{server.URL + "/../", server.URL + "/a%2fb", server.URL + "?q=1", strings.Replace(server.URL, "://", "://user:password@", 1), "file:///tmp/"} {
		h = browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: base})
		assert.Equal(t, 400, browseRequest(h, true, "GET", "7/repositories").Code)
	}
}

const testManifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"size":12},{"size":34}],"annotations":{"private":"hidden"}}`

func TestBrowseManifestAndDelete(t *testing.T) {
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(testManifest)))
	var deletes int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"))
		if r.Method == "DELETE" {
			assert.Equal(t, "/v2/team/app/manifests/"+digest, r.URL.Path)
			assert.Empty(t, r.URL.RawQuery)
			atomic.AddInt32(&deletes, 1)
			w.WriteHeader(202)
			return
		}
		assert.Equal(t, "/v2/team/app/manifests/v1", r.URL.Path)
		assert.Contains(t, r.Header.Get("Accept"), "application/vnd.oci.image.index.v1+json")
		w.Header().Set("Docker-Content-Digest", digest)
		io.WriteString(w, testManifest)
	}))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
	path := "7/manifest?repository=team/app&tag=v1"
	w := browseRequest(h, true, "GET", path)
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, fmt.Sprintf(`{"digest":%q,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":2,"size":46,"manifests":0,"canDelete":true}`, digest), w.Body.String())

	for _, suffix := range []string{"&digest=" + digest, "&confirm=true&digest=v1", "&confirm=true&digest=sha256:abc"} {
		assert.Equal(t, 400, browseRequest(h, true, "DELETE", path+suffix).Code)
	}
	assert.Equal(t, 409, browseRequest(h, true, "DELETE", path+"&confirm=true&digest=sha256:"+strings.Repeat("0", 64)).Code)
	assert.Zero(t, atomic.LoadInt32(&deletes))
	assert.Equal(t, 204, browseRequest(h, true, "DELETE", path+"&confirm=true&digest="+digest).Code)
	assert.Equal(t, int32(1), atomic.LoadInt32(&deletes))
}

func TestBrowseUnsupportedDelete(t *testing.T) {
	const index = `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","manifests":[{},{}]}`
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(index)))
	for _, test := range []struct{ digest, allow string }{{"", ""}, {digest, "GET, HEAD"}, {"sha256:" + strings.Repeat("a", 64), ""}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			w.Header().Set("Allow", test.allow)
			w.Header().Set("Docker-Content-Digest", test.digest)
			io.WriteString(w, index)
		}))
		h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
		path := "7/manifest?repository=team/app&tag=v1"
		w := browseRequest(h, true, "GET", path)
		require.Equal(t, 200, w.Code)
		var manifest map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &manifest))
		assert.Equal(t, false, manifest["canDelete"])
		assert.Equal(t, float64(2), manifest["manifests"])
		assert.Equal(t, 405, browseRequest(h, true, "DELETE", path+"&confirm=true&digest="+digest).Code)
		server.Close()
	}
}

func TestBrowseTLSAndSameOriginToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NotNil(t, r.TLS)
		if r.URL.Path == "/token" {
			user, password, ok := r.BasicAuth()
			assert.True(t, ok)
			assert.Equal(t, "manager", user)
			assert.Equal(t, "test-password", password)
			assert.Equal(t, "registry:catalog:*", r.URL.Query().Get("scope"))
			assert.Equal(t, "local", r.URL.Query().Get("service"))
			io.WriteString(w, `{"access_token":"sample-bearer"}`)
			return
		}
		assert.Equal(t, "/v2/_catalog", r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer sample-bearer" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token",service="local",scope="repository:other:push"`)
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, `{"repositories":["my/app"]}`)
	}))
	defer server.Close()
	registry := portainer.Registry{Type: portainer.CustomRegistry, URL: strings.TrimPrefix(server.URL, "https://"), Authentication: true, Username: "default", Password: "default-test-password"}
	assert.Equal(t, 502, browseRequest(browseHandler(registry), true, "GET", "7/repositories").Code)
	registry.ManagementConfiguration = &portainer.RegistryManagementConfiguration{
		Authentication: true, Username: "manager", Password: "test-password", TLSConfig: portainer.TLSConfiguration{TLS: true, TLSSkipVerify: true},
	}
	w := browseRequest(browseHandler(registry), true, "GET", "7/repositories")
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, `{"items":["my/app"],"next":""}`, w.Body.String())
}

func TestBrowseRejectsRedirectsChallengesAndInvalidResponses(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("another origin received a request") }))
	defer other.Close()
	for _, test := range []struct {
		path   string
		status int
	}{
		{"redirect", 502}, {"tokenredirect", 502}, {"external", 403}, {"forbidden", 403}, {"unavailable", 405}, {"malformed", 502}, {"toolarge", 502}, {"invalidname", 502}, {"missing", 502},
	} {
		t.Run(test.path, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					http.Redirect(w, r, other.URL, 302)
					return
				}
				switch test.path {
				case "redirect":
					http.Redirect(w, r, other.URL, 307)
				case "tokenredirect", "external":
					realm := "http://" + r.Host + "/token"
					if test.path == "external" {
						realm = other.URL + "/token"
					}
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`"`)
					http.Error(w, "private-upstream-detail", 401)
				case "forbidden":
					http.Error(w, "private-upstream-detail", 403)
				case "unavailable":
					http.Error(w, "private-upstream-detail", 405)
				case "malformed":
					io.WriteString(w, "private-upstream-detail")
				case "toolarge":
					io.WriteString(w, `{"repositories":[]}`+strings.Repeat(" ", 1<<17))
				case "invalidname":
					io.WriteString(w, `{"repositories":["../invalid"]}`)
				case "missing":
					io.WriteString(w, `{"message":"private-upstream-detail"}`)
				}
			}))
			defer server.Close()
			h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL, Authentication: true, Username: "reader", Password: "test-password"})
			w := browseRequest(h, true, "GET", "7/repositories")
			assert.Equal(t, test.status, w.Code)
			for _, hidden := range []string{"private-upstream-detail", server.URL, other.URL, "test-password"} {
				assert.NotContains(t, w.Body.String(), hidden)
			}
		})
	}
}

type registryResponseService struct {
	*testRegistryService
	registry portainer.Registry
}

func (s registryResponseService) Registries() ([]portainer.Registry, error) {
	return []portainer.Registry{s.registry}, nil
}

type registryResponseStore struct {
	browseStore
	service registryResponseService
}

func (s registryResponseStore) Registry() dataservices.RegistryService { return s.service }

func TestRegistryCredentialsStayServerSide(t *testing.T) {
	registry := portainer.Registry{ID: 7, Name: "test", Type: portainer.CustomRegistry, Authentication: true, Username: "reader", Password: "private-password", AccessToken: "private-token", ManagementConfiguration: &portainer.RegistryManagementConfiguration{Password: "private-management"}}
	s := registryResponseService{registry: registry, testRegistryService: &testRegistryService{
		getRegistry: func(portainer.RegistryID) (*portainer.Registry, error) { copy := registry; return &copy, nil },
		updateRegistry: func(_ portainer.RegistryID, r *portainer.Registry) error {
			assert.Equal(t, registry.Password, r.Password)
			assert.NotNil(t, r.ManagementConfiguration)
			return nil
		},
	}}
	h := browseHandler(registry)
	h.DataStore = registryResponseStore{service: s}
	for _, request := range []struct{ method, path string }{{"GET", "/registries"}, {"GET", "/registries/7"}, {"PUT", "/registries/7"}} {
		r := httptest.NewRequest(request.method, request.path, strings.NewReader(`{"Name":"updated"}`))
		r = r.WithContext(security.StoreRestrictedRequestContext(r, &security.RestrictedRequestContext{IsAdmin: true}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, 200, w.Code)
		assert.Contains(t, w.Body.String(), "reader")
		assert.NotContains(t, w.Body.String(), "private-")
	}
}

// Docker Distribution 2.8 returns all tags regardless of n and last.
func TestBrowseLegacyTagPagination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"name":"team/app","tags":["v3","v1","v2"]}`)
	}))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
	for cursor, want := range map[string]string{
		"":   `{"items":["v1","v2"],"next":"v2"}`,
		"v2": `{"items":["v3"],"next":""}`,
	} {
		w := browseRequest(h, true, "GET", "7/tags?repository=team/app&limit=2&last="+cursor)
		require.Equal(t, 200, w.Code)
		assert.JSONEq(t, want, w.Body.String())
	}
}

func TestBrowsePreservesRegistryCatalogOrder(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("last") == "team/app" {
			io.WriteString(w, `{"repositories":["team-web"]}`)
			return
		}
		io.WriteString(w, `{"repositories":["team/app","team-web"]}`)
	}))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
	for cursor, want := range map[string]string{
		"":         `{"items":["team/app"],"next":"team/app"}`,
		"team/app": `{"items":["team-web"],"next":""}`,
	} {
		w := browseRequest(h, true, "GET", "7/repositories?limit=1&last="+cursor)
		require.Equal(t, 200, w.Code)
		assert.JSONEq(t, want, w.Body.String())
	}
}

func TestBrowseFiltersCatalogWhenRegistryIgnoresCursor(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"repositories":["my/app","team/image","web"]}`)
	}))
	defer server.Close()
	h := browseHandler(portainer.Registry{Type: portainer.CustomRegistry, URL: server.URL})
	w := browseRequest(h, true, "GET", "7/repositories?limit=2&last=team/image")
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, `{"items":["web"],"next":""}`, w.Body.String())
}
