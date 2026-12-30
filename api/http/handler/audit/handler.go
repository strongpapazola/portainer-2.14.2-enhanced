package audit

import (
	"encoding/csv"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
)

type Handler struct {
	*mux.Router
	store dataservices.AuditLogService
	Loki  *security.LokiAuditExporter
}
type listResponse struct {
	Logs          []portainer.AuditLog `json:"logs"`
	TotalCount    int                  `json:"totalCount"`
	RetentionDays int                  `json:"retentionDays"`
	Loki          *security.LokiStatus `json:"loki,omitempty"`
}

func NewHandler(bouncer *security.RequestBouncer, dataStore dataservices.DataStore) *Handler {
	h := &Handler{Router: mux.NewRouter(), store: dataStore.AuditLog()}
	h.Handle("/audit/logs", bouncer.AdminAccess(httperror.LoggerHandler(h.list))).Methods(http.MethodGet)
	return h
}

func number(q url.Values, key string, fallback, min, max int64) (int64, error) {
	if q.Get(key) == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(q.Get(key), 10, 64)
	if err != nil || n < min || n > max {
		return 0, errors.New("invalid " + key)
	}
	return n, nil
}

func (handler *Handler) list(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	kind, result := q.Get("type"), q.Get("result")
	from, err1 := number(q, "from", 0, 0, 253402300799)
	to, err2 := number(q, "to", time.Now().Unix(), 0, 253402300799)
	page, err3 := number(q, "page", 1, 1, 10000)
	limit, err4 := number(q, "limit", 25, 1, 100)
	keyword := strings.ToLower(strings.TrimSpace(q.Get("keyword")))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || from > to || len(keyword) > 256 ||
		(kind != "" && kind != "auth" && kind != "activity") || (result != "" && result != "success" && result != "failure") {
		return &httperror.HandlerError{http.StatusBadRequest, "Invalid audit filter", errors.New("invalid audit filter")}
	}
	logs, err := handler.store.AuditLogs()
	if err != nil {
		return &httperror.HandlerError{http.StatusInternalServerError, "Cannot retrieve audit logs", err}
	}
	filtered := make([]portainer.AuditLog, 0, len(logs))
	for _, event := range logs {
		auth := event.Action == "login" || event.Action == "logout"
		if event.Timestamp < from || event.Timestamp > to || (kind == "auth" && !auth) || (kind == "activity" && auth) {
			continue
		}
		if result != "" && event.Success != (result == "success") {
			continue
		}
		if keyword != "" && !strings.Contains(strings.ToLower(strings.Join([]string{event.Username, event.Action, event.Context, event.RemoteAddr, event.Path, event.Method, strconv.Itoa(event.Status), strconv.Itoa(int(event.EndpointID))}, " ")), keyword) {
			continue
		}
		filtered = append(filtered, event)
	}
	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if a.Timestamp == b.Timestamp {
			return a.ID > b.ID
		}
		return a.Timestamp > b.Timestamp
	})
	if q.Get("format") == "csv" {
		writeCSV(w, filtered)
		return nil
	}
	total := int64(len(filtered))
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return response.JSON(w, listResponse{
		Logs: filtered[start:end], TotalCount: int(total),
		RetentionDays: int(handler.store.Retention() / (24 * time.Hour)),
		Loki:          handler.Loki.Status(),
	})
}

func writeCSV(w http.ResponseWriter, events []portainer.AuditLog) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=audit.csv")
	writer := csv.NewWriter(w)
	defer writer.Flush()
	writer.Write([]string{"ID", "UTC", "User ID", "Username", "Remote IP", "Action", "Context", "Environment ID", "Method", "Path", "Status"})
	for _, e := range events {
		row := []string{strconv.Itoa(e.ID), time.Unix(e.Timestamp, 0).UTC().Format(time.RFC3339), strconv.Itoa(int(e.UserID)), e.Username, e.RemoteAddr, e.Action, e.Context, strconv.Itoa(int(e.EndpointID)), e.Method, e.Path, strconv.Itoa(e.Status)}
		for i, s := range row {
			// CSV quoting alone does not prevent spreadsheet formula execution.
			if trimmed := strings.TrimSpace(s); trimmed != "" && strings.ContainsAny(trimmed[:1], "=+-@") {
				row[i] = "'" + s
			}
		}
		if writer.Write(row) != nil {
			return
		}
	}
}
