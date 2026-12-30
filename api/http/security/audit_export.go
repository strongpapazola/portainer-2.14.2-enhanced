package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
)

const (
	lokiURLEnv       = "PORTAINER_AUDIT_LOKI_URL"
	lokiTokenFileEnv = "PORTAINER_AUDIT_LOKI_BEARER_TOKEN_FILE"
	lokiQueueSize    = 256
	lokiTimeout      = 5 * time.Second
)

// LokiStatus contains delivery counts since Hub startup. It omits configuration.
type LokiStatus struct {
	Sent    uint64 `json:"sent"`
	Failed  uint64 `json:"failed"`
	Dropped uint64 `json:"dropped"`
}

type LokiAuditExporter struct {
	endpoint string
	bearer   string
	client   *http.Client
	queue    chan portainer.AuditLog
	mu       sync.Mutex
	status   LokiStatus
	done     chan struct{}
}

func (e *LokiAuditExporter) Status() *LokiStatus {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status
	return &s
}

type lokiPush struct {
	Streams []lokiStream `json:"streams"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

// NewLokiAuditExporter enables opt-in audit delivery. The URL and optional
// bearer token file are read from the process environment so they never enter
// the Portainer database or backup archive.
func NewLokiAuditExporter(ctx context.Context) *LokiAuditExporter {
	endpoint := strings.TrimSpace(os.Getenv(lokiURLEnv))
	if endpoint == "" {
		return nil
	}
	token := ""
	if filename := strings.TrimSpace(os.Getenv(lokiTokenFileEnv)); filename != "" {
		f, err := os.Open(filename)
		if err != nil {
			log.Print("Cannot enable audit Loki export: token file could not be opened")
			return nil
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 4097))
		token = strings.TrimSpace(string(data))
		if err != nil || len(data) > 4096 || token == "" || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			log.Print("Cannot enable audit Loki export: invalid token file")
			return nil
		}
	}
	exporter, err := newLokiAuditExporter(ctx, endpoint, token)
	if err != nil {
		log.Printf("Cannot enable audit Loki export: %v", err)
		return nil
	}
	return exporter
}

func newLokiAuditExporter(ctx context.Context, endpoint, bearer string) (*LokiAuditExporter, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("Loki URL must be an http(s) URL without credentials or query parameters")
	}
	if bearer != "" && u.Scheme != "https" {
		return nil, errors.New("Loki bearer authentication requires HTTPS")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/loki/api/v1/push"
	}
	exporter := &LokiAuditExporter{
		endpoint: u.String(),
		bearer:   bearer,
		client:   &http.Client{Timeout: lokiTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		queue:    make(chan portainer.AuditLog, lokiQueueSize),
		done:     make(chan struct{}),
	}
	go exporter.run(ctx)
	return exporter, nil
}

func (e *LokiAuditExporter) Publish(event portainer.AuditLog) {
	if e == nil {
		return
	}
	select {
	case e.queue <- event:
	default:
		e.mu.Lock()
		e.status.Dropped++
		e.mu.Unlock()
	}
}

func (e *LokiAuditExporter) run(ctx context.Context) {
	defer close(e.done)
	var nextWarning time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-e.queue:
			batch := []portainer.AuditLog{event}
			for len(e.queue) > 0 && len(batch) < 64 {
				batch = append(batch, <-e.queue)
			}
			err := e.send(ctx, batch)
			e.mu.Lock()
			if err != nil {
				e.status.Failed += uint64(len(batch))
			} else {
				e.status.Sent += uint64(len(batch))
			}
			e.mu.Unlock()
			if err != nil && time.Now().After(nextWarning) && ctx.Err() == nil {
				log.Print("Cannot export audit events to Loki. See audit delivery counts.")
				nextWarning = time.Now().Add(time.Minute)
			}
		}
	}
}

func (e *LokiAuditExporter) send(ctx context.Context, batch []portainer.AuditLog) error {
	stream := lokiStream{Stream: map[string]string{"app": "portainer", "source": "audit"}}
	for _, event := range batch {
		line, err := json.Marshal(event)
		if err != nil {
			return err
		}
		stream.Values = append(stream.Values, [2]string{strconv.FormatInt(event.Timestamp*int64(time.Second), 10), string(line)})
	}
	payload, err := json.Marshal(lokiPush{Streams: []lokiStream{stream}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+e.bearer)
	}
	res, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK {
		return errors.New("Loki returned a non-success status")
	}
	return nil
}
