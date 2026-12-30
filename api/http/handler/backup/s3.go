package backup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/response"
	operations "github.com/portainer/portainer/api/backup"
	"github.com/robfig/cron/v3"
)

const scheduleFile = "backup-s3-schedule.json"

var (
	errBusy     = errors.New("A backup is already running")
	errSchedule = errors.New("Enter a valid five-field UTC cron schedule")
)

type s3Schedule struct {
	Enabled bool
	Cron    string
}

type s3Status struct {
	s3Schedule
	Configured, Running, Failed, ScheduleError bool
	Error                                      string
	TimestampUTC, NextRunUTC                   *time.Time
}

type s3Manager struct {
	filename   string
	configured func() bool
	run        func(context.Context) error

	mu       sync.Mutex
	state    s3Status
	schedule cron.Schedule
	timer    *time.Timer
}

// The separate schedule file never contains the destination or credentials.
// No timer is created until an administrator explicitly enables a schedule.
func newS3Manager(dataDir string, configured func() bool, run func(context.Context) error) *s3Manager {
	m := &s3Manager{filename: filepath.Join(dataDir, scheduleFile), configured: configured, run: run}
	file, err := os.Open(m.filename)
	if os.IsNotExist(err) {
		return m
	}
	if err != nil {
		m.state.ScheduleError = true
		return m
	}
	defer file.Close()
	settings, err := decodeSchedule(io.LimitReader(file, 1024))
	if err != nil {
		m.state.ScheduleError = true
		return m
	}
	schedule, err := settings.parse()
	if err != nil {
		m.state.ScheduleError = true
		return m
	}
	m.mu.Lock()
	m.state.s3Schedule, m.schedule = settings, schedule
	m.arm()
	m.mu.Unlock()
	return m
}

func decodeSchedule(r io.Reader) (s3Schedule, error) {
	var payload struct {
		Enabled *bool
		Cron    string
	}
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if d.Decode(&payload) != nil || payload.Enabled == nil || d.Decode(new(interface{})) != io.EOF {
		return s3Schedule{}, errSchedule
	}
	if !*payload.Enabled {
		return s3Schedule{}, nil
	}
	return s3Schedule{Enabled: true, Cron: strings.TrimSpace(payload.Cron)}, nil
}

func (s s3Schedule) parse() (cron.Schedule, error) {
	if !s.Enabled {
		return nil, nil
	}
	if len(s.Cron) > 128 || len(strings.Fields(s.Cron)) != 5 || strings.ContainsAny(s.Cron, "=@\n\r") {
		return nil, errSchedule
	}
	schedule, err := cron.ParseStandard(s.Cron)
	if err != nil || schedule.Next(time.Now().UTC()).IsZero() {
		return nil, errSchedule
	}
	return schedule, nil
}

func (m *s3Manager) save(settings s3Schedule) error {
	schedule, err := settings.parse()
	if err != nil {
		return err
	}
	if settings.Enabled && !m.configured() {
		return operations.ErrS3Config
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	temp, err := os.CreateTemp(filepath.Dir(m.filename), ".backup-schedule-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := json.NewEncoder(temp).Encode(settings); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), m.filename); err != nil {
		return err
	}
	if m.timer != nil {
		m.timer.Stop()
	}
	m.state.s3Schedule, m.schedule = settings, schedule
	m.state.ScheduleError = false
	m.arm()
	return nil
}

// arm runs under mu. Compare the scheduled instant by identity so a
// callback racing with disable or reschedule cannot start a stale job.
func (m *s3Manager) arm() {
	m.timer, m.state.NextRunUTC = nil, nil
	if m.schedule == nil {
		return
	}
	next := m.schedule.Next(time.Now().UTC())
	m.state.NextRunUTC = &next
	m.timer = time.AfterFunc(time.Until(next), func() { m.tick(&next) })
}

func (m *s3Manager) tick(expected *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected == nil || expected != m.state.NextRunUTC {
		return
	}
	m.arm()
	_ = m.startLocked() // Skip any tick that overlaps a running backup.
}

func (m *s3Manager) status() s3Status {
	m.mu.Lock()
	state := m.state
	m.mu.Unlock()
	state.Configured = m.configured()
	return state
}

// Local downloads and uploads share a single reservation until transmission ends.
func (m *s3Manager) acquire() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Running {
		return false
	}
	m.state.Running = true
	return true
}

func (m *s3Manager) release() {
	m.mu.Lock()
	m.state.Running = false
	m.mu.Unlock()
}

func (m *s3Manager) start() error {
	if !m.configured() {
		return operations.ErrS3Config
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startLocked()
}

func (m *s3Manager) startLocked() error {
	if m.state.Running {
		return errBusy
	}
	m.state.Running = true
	go func() {
		err := m.run(context.Background())
		now := time.Now().UTC()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.state.Running = false
		m.state.TimestampUTC = &now
		m.state.Failed = err != nil
		switch err {
		case nil:
			m.state.Error = ""
		case operations.ErrS3Config, operations.ErrS3Archive, operations.ErrS3Timeout, operations.ErrS3Upload:
			m.state.Error = err.Error()
		default:
			m.state.Error = "Backup failed"
		}
	}()
	return nil
}

func (h *Handler) s3Status(w http.ResponseWriter, _ *http.Request) *httperror.HandlerError {
	w.Header().Set("Cache-Control", "no-store")
	return response.JSON(w, h.s3.status())
}

func (h *Handler) s3Settings(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	settings, err := decodeSchedule(http.MaxBytesReader(w, r.Body, 1024))
	if err == nil {
		err = h.s3.save(settings)
	}
	switch err {
	case nil:
		return h.s3Status(w, r)
	case errSchedule:
		return &httperror.HandlerError{StatusCode: http.StatusBadRequest, Message: errSchedule.Error()}
	case operations.ErrS3Config:
		return &httperror.HandlerError{StatusCode: http.StatusConflict, Message: operations.ErrS3Config.Error()}
	default:
		return &httperror.HandlerError{StatusCode: http.StatusInternalServerError, Message: "Unable to save the backup schedule"}
	}
}

func (h *Handler) s3Execute(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	var payload map[string]interface{}
	if err != nil || len(data) != 0 && (json.Unmarshal(data, &payload) != nil || payload == nil || len(payload) != 0) {
		return &httperror.HandlerError{StatusCode: http.StatusBadRequest, Message: "Backup execution does not accept settings"}
	}
	if err := h.s3.start(); err != nil {
		return &httperror.HandlerError{StatusCode: http.StatusConflict, Message: err.Error()}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	return nil
}
