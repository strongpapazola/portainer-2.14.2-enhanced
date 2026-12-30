package security

import (
	"encoding/json"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditOnlyExternalRequestMetadata(t *testing.T) {
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	h := AuditRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Implements(t, (*http.Flusher)(nil), w)
		AuditIdentity(r, 7, "user", "")
		AuditIdentity(r.Clone(r.Context()), 8, "nested", "")
		w.WriteHeader(403)
	}), store.AuditLog(), nil)
	for _, url := range []string{"/api/endpoints/29/kubernetes/portainer/page?token=hidden", "/api/webhooks/hidden", "/api/stacks/webhooks/hidden", "/api/auth", "/api/auth/logout", "/api/auth/oauth/validate"} {
		req := httptest.NewRequest("POST", url, strings.NewReader("hidden"))
		req.Header.Set("Authorization", "Bearer hidden")
		req.Header.Set("X-Forwarded-For", "hidden")
		req.Header.Set("Cookie", "hidden")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	logs, err := store.AuditLog().AuditLogs()
	require.NoError(t, err)
	require.Len(t, logs, 6)
	raw, err := json.Marshal(logs)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "hidden")
	for _, event := range logs {
		require.Equal(t, portainer.UserID(7), event.UserID)
		require.Equal(t, "user", event.Username)
		require.False(t, event.Success)
		require.Equal(t, http.StatusForbidden, event.Status)
	}
	require.Equal(t, portainer.EndpointID(29), logs[0].EndpointID)
	require.Equal(t, "login", logs[3].Action)
	require.Equal(t, "logout", logs[4].Action)
	require.Equal(t, "login", logs[5].Action)
}

type recordingAuditSink struct {
	events chan portainer.AuditLog
}

func (s *recordingAuditSink) Publish(event portainer.AuditLog) {
	s.events <- event
}

func TestAuditSinkReceivesSanitizedPersistedEvent(t *testing.T) {
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	sink := &recordingAuditSink{events: make(chan portainer.AuditLog, 1)}
	h := AuditRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		AuditIdentity(r, 7, "user\nname", "Internal")
		w.WriteHeader(http.StatusForbidden)
	}), store.AuditLog(), sink)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/example", nil))
	select {
	case event := <-sink.events:
		require.Equal(t, "username", event.Username)
		require.Equal(t, "Internal", event.Context)
		require.Equal(t, http.StatusForbidden, event.Status)
	case <-time.After(time.Second):
		t.Fatal("audit sink did not receive event")
	}
}
