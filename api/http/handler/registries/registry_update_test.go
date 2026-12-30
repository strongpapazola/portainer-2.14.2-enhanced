package registries

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	"github.com/stretchr/testify/assert"
)

func ps(s string) *string {
	return &s
}

func pb(b bool) *bool {
	return &b
}

type TestBouncer struct{}

func (t TestBouncer) AdminAccess(h http.Handler) http.Handler {
	return h
}

func (t TestBouncer) AuthenticatedAccess(h http.Handler) http.Handler {
	return h
}

func (t TestBouncer) AuthorizedEndpointOperation(r *http.Request, endpoint *portainer.Endpoint) error {
	return nil
}

// TODO, no i don't know what this is actually intended to test either.
func delete_TestHandler_registryUpdate(t *testing.T) {
	payload := registryUpdatePayload{
		Name:           ps("Updated test registry"),
		URL:            ps("http://example.org/feed"),
		BaseURL:        ps("http://example.org"),
		Authentication: pb(true),
		Username:       ps("username"),
		Password:       ps("password"),
	}
	payloadBytes, err := json.Marshal(payload)
	assert.NoError(t, err)
	registry := portainer.Registry{Type: portainer.ProGetRegistry, ID: 5}
	r := httptest.NewRequest(http.MethodPut, "/registries/5", bytes.NewReader(payloadBytes))
	w := httptest.NewRecorder()

	restrictedContext := &security.RestrictedRequestContext{
		IsAdmin: true,
		UserID:  portainer.UserID(1),
	}

	ctx := security.StoreRestrictedRequestContext(r, restrictedContext)
	r = r.WithContext(ctx)

	updatedRegistry := portainer.Registry{}
	handler := newHandler(nil)
	handler.initRouter(TestBouncer{})
	handler.DataStore = testDataStore{
		registry: &testRegistryService{
			getRegistry: func(_ portainer.RegistryID) (*portainer.Registry, error) {
				return &registry, nil
			},
			updateRegistry: func(ID portainer.RegistryID, r *portainer.Registry) error {
				assert.Equal(t, ID, r.ID)
				updatedRegistry = *r
				return nil
			},
		},
	}

	handler.Router.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	// Registry type should remain intact
	assert.Equal(t, registry.Type, updatedRegistry.Type)

	assert.Equal(t, *payload.Name, updatedRegistry.Name)
	assert.Equal(t, *payload.URL, updatedRegistry.URL)
	assert.Equal(t, *payload.BaseURL, updatedRegistry.BaseURL)
	assert.Equal(t, *payload.Authentication, updatedRegistry.Authentication)
	assert.Equal(t, *payload.Username, updatedRegistry.Username)
	assert.Equal(t, *payload.Password, updatedRegistry.Password)

}

func TestCustomRegistryURLChangeRequiresFreshCredentials(t *testing.T) {
	for _, tt := range []struct {
		payload string
		code    int
		auth    bool
	}{
		{`{"URL":"new.example"}`, 400, false},
		{`{"URL":"new.example","Authentication":true,"Username":"new","Password":""}`, 400, false},
		{`{"URL":"new.example","Authentication":false}`, 200, false},
		{`{"URL":"new.example","Authentication":true,"Username":"new","Password":"fresh"}`, 200, true},
	} {
		reg := portainer.Registry{Type: portainer.CustomRegistry, ID: 5, URL: "old.example", Authentication: true, Username: "old", Password: "old-pass", AccessToken: "old-token", ManagementConfiguration: &portainer.RegistryManagementConfiguration{Password: "old-management"}}
		h := newHandler(nil)
		h.initRouter(TestBouncer{})
		saved := false
		h.DataStore = registryResponseStore{service: registryResponseService{registry: reg, testRegistryService: &testRegistryService{
			getRegistry: func(portainer.RegistryID) (*portainer.Registry, error) { copy := reg; return &copy, nil },
			updateRegistry: func(_ portainer.RegistryID, r *portainer.Registry) error {
				saved = true
				assert.Nil(t, r.ManagementConfiguration)
				assert.Empty(t, r.AccessToken)
				assert.Equal(t, tt.auth, r.Authentication)
				if tt.auth {
					assert.Equal(t, "new", r.Username)
					assert.Equal(t, "fresh", r.Password)
				} else {
					assert.Empty(t, r.Username)
					assert.Empty(t, r.Password)
				}
				return nil
			},
		}}}
		r := httptest.NewRequest(http.MethodPut, "/registries/5", bytes.NewBufferString(tt.payload))
		r = r.WithContext(security.StoreRestrictedRequestContext(r, &security.RestrictedRequestContext{IsAdmin: true}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assert.Equal(t, tt.code, w.Code)
		assert.Equal(t, tt.code == 200, saved)
	}
}
