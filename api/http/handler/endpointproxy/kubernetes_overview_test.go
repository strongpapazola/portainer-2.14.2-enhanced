package endpointproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
)

type overviewTestTransport func(*http.Request) (*http.Response, error)

func (transport overviewTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestOverviewPreservesCallerAndFiltersNamespaces(t *testing.T) {
	request := &http.Request{}
	ctx := security.StoreTokenData(request, &portainer.TokenData{ID: 7, Role: portainer.StandardUserRole})
	remaining := int64(maxOverviewBytes)
	reader := kubeOverviewReader{
		remaining: &remaining,
		proxy: &httputil.ReverseProxy{
			Director: func(*http.Request) {},
			Transport: overviewTestTransport(func(req *http.Request) (*http.Response, error) {
				token, err := security.RetrieveTokenData(req)
				if err != nil || token.ID != 7 || token.Role != portainer.StandardUserRole {
					return nil, errors.New("incorrect caller")
				}
				status, body := http.StatusOK, ""
				switch req.URL.Path {
				case "/api/v1/namespaces":
					body = `{"items":[{"metadata":{"name":"visible"}},{"metadata":{"name":"restricted"}}]}`
				case "/api/v1/namespaces/visible/status":
					body = `{"metadata":{"name":"visible"}}`
				case "/api/v1/namespaces/restricted/status":
					status = http.StatusForbidden
				default:
					return nil, errors.New("unexpected request")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			}),
		},
	}
	list, err := reader.namespaces(ctx, false)
	if err != nil || len(list) != 1 || list[0].Name != "visible" {
		t.Fatalf("expected just the permitted namespace, got %v, %v", list, err)
	}
}

func TestOverviewStripsFullSecretValues(t *testing.T) {
	remaining := int64(maxOverviewBytes)
	reader := kubeOverviewReader{
		remaining: &remaining,
		proxy: &httputil.ReverseProxy{
			Director: func(*http.Request) {},
			Transport: overviewTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Accept") != kubeMetadata {
					return nil, errors.New("expected a metadata request")
				}
				const body = `{"items":[{"metadata":{"name":"example","namespace":"demo"},"data":{"value":"fixture-value"}}]}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			}),
		},
	}
	for _, dashboard := range []bool{false, true} {
		resources, err := reader.resources(context.Background(), []string{"demo"}, []overviewResource{{"secrets", "/api/v1", true}}, dashboard)
		if err != nil {
			t.Fatal(err)
		}
		items := resources["secrets"]
		if len(items) != 1 || string(items[0]) != `{"metadata":{"name":"example","namespace":"demo"}}` {
			t.Fatal("expected only projected metadata")
		}
	}
}
