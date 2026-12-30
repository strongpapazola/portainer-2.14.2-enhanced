package security

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/stretchr/testify/require"
)

func TestLokiAuditDelivery(t *testing.T) {
	messages := make(chan lokiPush, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/push" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer sample-token" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("incorrect request metadata")
		}
		var p lokiPush
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		messages <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte("sample-token\n"), 0600))
	t.Setenv(lokiTokenFileEnv, file)
	t.Setenv(lokiURLEnv, server.URL)
	e := NewLokiAuditExporter(ctx)
	require.NotNil(t, e)
	e.client.Transport = server.Client().Transport
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	h := AuditRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		AuditIdentity(r, 7, "viewer", "Internal")
		w.WriteHeader(403)
	}), store.AuditLog(), e)
	r := httptest.NewRequest(http.MethodPost, "/api/stacks/webhooks/secret?token=hidden", strings.NewReader("hidden"))
	r.Header.Set("Authorization", "Bearer hidden")
	h.ServeHTTP(httptest.NewRecorder(), r)
	events, err := store.AuditLog().AuditLogs()
	require.NoError(t, err)
	require.Len(t, events, 1)
	select {
	case p := <-messages:
		require.Len(t, p.Streams, 1)
		s := p.Streams[0]
		require.Equal(t, map[string]string{"app": "portainer", "source": "audit"}, s.Stream)
		require.Len(t, s.Values, 1)
		require.Equal(t, strconv.FormatInt(events[0].Timestamp*1000000000, 10), s.Values[0][0])
		line := s.Values[0][1]
		for _, v := range []string{"sample-token", "hidden", "secret"} {
			require.NotContains(t, line, v)
		}
		var event portainer.AuditLog
		require.NoError(t, json.Unmarshal([]byte(line), &event))
		require.Equal(t, events[0], event)
		require.Equal(t, "/api/stacks/webhooks/[redacted]", event.Path)
	case <-time.After(3 * time.Second):
		t.Fatal("no audit delivery")
	}
	require.Eventually(t, func() bool { return e.Status().Sent == 1 }, time.Second, 10*time.Millisecond)
}

func TestLokiDisabledAndInvalidConfiguration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv(lokiURLEnv, "")
	e := NewLokiAuditExporter(ctx)
	require.Nil(t, e)
	require.Nil(t, e.Status())
	var sink AuditSink = e
	sink.Publish(portainer.AuditLog{})
	for _, url := range []string{"http://user:pass@localhost", "http://localhost?api=key", "ftp://invalid", "https://:8080", "https://invalid/#token"} {
		_, err := newLokiAuditExporter(ctx, url, "")
		require.Error(t, err)
	}
	_, err := newLokiAuditExporter(ctx, "http://example.invalid", "secret")
	require.Error(t, err)
	t.Setenv(lokiURLEnv, "https://example.invalid")
	file := filepath.Join(t.TempDir(), "token")
	t.Setenv(lokiTokenFileEnv, file)
	require.Nil(t, NewLokiAuditExporter(ctx))
	for _, value := range []string{"\n", "abc\r\n123", strings.Repeat("X", 4097)} {
		require.NoError(t, os.WriteFile(file, []byte(value), 0600))
		require.Nil(t, NewLokiAuditExporter(ctx))
	}
}

func TestLokiRejectsRedirectAndFailedResponse(t *testing.T) {
	var redirects int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/push":
			http.Redirect(w, r, "/other", 307)
		case "/error":
			w.WriteHeader(503)
		case "/blocked":
			w.WriteHeader(260)
		default:
			atomic.AddInt32(&redirects, 1)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, path := range []string{"/push", "/error", "/blocked"} {
		e, err := newLokiAuditExporter(ctx, server.URL+path, "")
		require.NoError(t, err)
		e.Publish(portainer.AuditLog{})
		require.Eventually(t, func() bool { return e.Status().Failed == 1 }, time.Second, 10*time.Millisecond)
		require.Zero(t, e.Status().Sent)
	}
	require.Zero(t, atomic.LoadInt32(&redirects))
}

func TestLokiSlowSinkIsBoundedAndCancellable(t *testing.T) {
	busy := make(chan struct{}, 1)
	unblock := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case busy <- struct{}{}:
		default:
		}
		<-unblock
	}))
	defer server.Close()
	defer close(unblock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, err := newLokiAuditExporter(ctx, server.URL, "")
	require.NoError(t, err)
	e.Publish(portainer.AuditLog{})
	select {
	case <-busy:
	case <-time.After(time.Second):
		t.Fatal("worker never started")
	}
	for i := 0; i < lokiQueueSize+2; i++ {
		e.Publish(portainer.AuditLog{})
	}
	require.Equal(t, uint64(2), e.Status().Dropped)
	cancel()
	select {
	case <-e.done:
	case <-time.After(time.Second):
		t.Fatal("worker was not cancelled")
	}
}
