package security

import (
	"bufio"
	"context"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/felixge/httpsnoop"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
)

type auditKey struct{}
type requestEvent struct {
	sync.Mutex
	event portainer.AuditLog
}

// AuditSink receives already-sanitized audit events without blocking the HTTP
// request path. Implementations must treat events as immutable snapshots.
type AuditSink interface {
	Publish(portainer.AuditLog)
}

// The outer request owns the event, even when a page performs parallel reads.
func AuditIdentity(r *http.Request, id portainer.UserID, username, source string) {
	if entry, ok := r.Context().Value(auditKey{}).(*requestEvent); ok {
		entry.Lock()
		defer entry.Unlock()
		if entry.event.UserID != 0 {
			return
		}
		if len(username) > 128 {
			username = username[:128]
		}
		entry.event.UserID = id
		entry.event.Username = strings.Map(func(c rune) rune {
			if c < 32 || c == 127 {
				return -1
			}
			return c
		}, username)
		if source != "" {
			entry.event.Context = source
		}
	}
}

func auditEndpoint(r *http.Request, id portainer.EndpointID) {
	if entry, ok := r.Context().Value(auditKey{}).(*requestEvent); ok {
		entry.Lock()
		defer entry.Unlock()
		if entry.event.EndpointID == 0 {
			entry.event.EndpointID = id
		}
	}
}

var safeSegment = regexp.MustCompile("^[a-zA-Z0-9._-]{1,80}$")

// Never record query strings, webhook capabilities, or arbitrary proxy suffixes.
func auditPath(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/api/"), "/")
	if len(parts) > 16 {
		parts = parts[:16]
	}
	for i, part := range parts {
		switch strings.ToLower(part) {
		case "webhooks", "webhook", "tokens", "token", "apikeys", "api_keys", "credentials", "proxy", "redirect", "browse", "auths":
			if i+1 < len(parts) {
				return "/api/" + strings.Join(parts[:i+1], "/") + "/[redacted]"
			}
		}
		if !safeSegment.MatchString(part) {
			parts[i] = "[redacted]"
		}
	}
	return "/api/" + strings.Join(parts, "/")
}

func AuditRequests(next http.Handler, store dataservices.AuditLogService, sink AuditSink) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		addr, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			addr = ""
		}
		event := portainer.AuditLog{Action: "request", Method: r.Method, Path: auditPath(p), RemoteAddr: addr}
		if len(event.Method) > 16 {
			event.Method = "unknown"
		}
		switch p {
		case "/api/auth", "/api/auth/oauth/validate":
			event.Action = "login"
		case "/api/auth/logout":
			event.Action = "logout"
		}
		parts := strings.Split(p, "/")
		if len(parts) > 3 && (parts[2] == "endpoints" || parts[2] == "kubernetes") {
			if id, err := strconv.Atoi(parts[3]); err == nil && id > 0 {
				event.EndpointID = portainer.EndpointID(id)
			}
		}
		entry := &requestEvent{event: event}
		r = r.WithContext(context.WithValue(r.Context(), auditKey{}, entry))
		var once sync.Once
		record := func(code int) {
			once.Do(func() {
				entry.Lock()
				e := entry.event
				entry.Unlock()
				e.Status = code
				e.Success = code < 400
				// Skip anonymous probes, health checks and the audit viewer's own reads.
				if e.Action == "request" && e.Success && (p == "/api/audit/logs" || (e.UserID == 0 && (r.Method == http.MethodGet || r.Method == http.MethodHead))) {
					return
				}
				if e.Action == "request" && e.UserID == 0 && code != 401 && code != 403 && !strings.Contains(p, "/webhooks/") && p != "/api/users/admin/init" && p != "/api/restore" {
					return
				}
				if err := store.Create(&e); err != nil {
					log.Printf("Cannot store audit event: %v", err)
				}
				if sink != nil {
					sink.Publish(e)
				}
			})
		}
		defer func() {
			if v := recover(); v != nil {
				record(500)
				panic(v)
			}
		}()
		writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
			Hijack: func(next httpsnoop.HijackFunc) httpsnoop.HijackFunc {
				return func() (net.Conn, *bufio.ReadWriter, error) {
					conn, rw, err := next()
					if err == nil {
						record(http.StatusSwitchingProtocols)
					}
					return conn, rw, err
				}
			},
		})
		metrics := httpsnoop.CaptureMetrics(next, writer, r)
		record(metrics.Code)
	})
}

func PruneAuditLogs(ctx context.Context, store dataservices.AuditLogService) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := store.DeleteBefore(time.Now().Add(-store.Retention()).Unix()); err != nil {
			log.Printf("Cannot prune audit events: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
