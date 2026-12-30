package backup

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/demo"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/jwt"
	"github.com/stretchr/testify/require"
)

func TestS3AdminOnly(t *testing.T) {
	t.Setenv("PORTAINER_BACKUP_S3_FILE", "")
	_, store, cleanup := datastore.MustNewTestStore(true, false)
	defer cleanup()
	user := &portainer.User{Username: "test", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(user))
	service, err := jwt.NewService("1h", store)
	require.NoError(t, err)
	token, err := service.GenerateToken(&portainer.TokenData{ID: user.ID, Role: user.Role, Username: user.Username})
	require.NoError(t, err)
	handler := NewHandler(security.NewRequestBouncer(store, service, nil), store, offlinegate.NewOfflineGate(), t.TempDir(), nil, nil, &demo.Service{})
	request := func(method, url, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/backup"+url, strings.NewReader(body))
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		require.NotContains(t, w.Body.String(), "not-a-secret")
		return w
	}
	status := request("GET", "/s3/status", token, "")
	require.Equal(t, 200, status.Code)
	require.Equal(t, "no-store", status.Header().Get("Cache-Control"))
	require.Contains(t, status.Body.String(), `"Configured":false`)
	require.Equal(t, 409, request("POST", "/s3/execute", token, "{}").Code)
	require.Equal(t, 409, request("POST", "/s3/settings", token, `{"Enabled":true,"Cron":"0 2 * * *"}`).Code)
	for _, invalid := range []string{
		`{}`, `null`, `{"Enabled":false}{}`, `{"Enabled":false,"Password":"not-a-secret"}`,
		`{"Enabled":true,"Cron":"TZ=not-a-secret"}`, `{"Enabled":true,"Cron":"@every 1s"}`,
		`{"Enabled":true,"Cron":"0 0 31 2 *"}`, `{"Enabled":true,"Cron":"* * * * * *"}`, strings.Repeat("x", 4096),
	} {
		require.Equal(t, 400, request("POST", "/s3/settings", token, invalid).Code)
	}
	require.Equal(t, 400, request("POST", "/s3/execute", token, `{"Endpoint":"not-a-secret"}`).Code)
	require.Equal(t, 200, request("POST", "/s3/settings", token, `{"Enabled":false}`).Code)

	// Exercise the real credential loader and routes without contacting a remote service.
	done := make(chan struct{})
	handler.s3.run = func(context.Context) error { <-done; return nil }
	name := filepath.Join(t.TempDir(), "backup-config")
	require.NoError(t, os.WriteFile(name, []byte(`{"region":"us-east-1","bucket":"test-bucket","accessKeyId":"not-a-secret","secretAccessKey":"not-a-secret","password":"not-a-secret"}`), 0600))
	t.Setenv("PORTAINER_BACKUP_S3_FILE", name)
	require.Equal(t, 200, request("POST", "/s3/settings", token, `{"Enabled":true,"Cron":"0 2 * * *"}`).Code)
	require.Contains(t, request("GET", "/s3/settings", token, "").Body.String(), `"Cron":"0 2 * * *"`)
	require.Equal(t, 200, request("POST", "/s3/settings", token, `{"Enabled":false}`).Code)
	require.Equal(t, 202, request("POST", "/s3/execute", token, "{}").Code)
	require.Contains(t, request("GET", "/s3/status", token, "").Body.String(), `"Running":true`)
	require.Equal(t, 409, request("POST", "/s3/execute", token, "{}").Code)
	require.Equal(t, 409, request("POST", "", token, "{}").Code)
	close(done)
	require.Eventually(t, func() bool { return !handler.s3.status().Running }, time.Second, time.Millisecond)

	// A JWT issued before demotion must not bypass the live administrator check.
	user.Role = portainer.StandardUserRole
	require.NoError(t, store.User().UpdateUser(user.ID, user))
	for _, route := range [][2]string{{"GET", "/s3/status"}, {"GET", "/s3/settings"}, {"POST", "/s3/settings"}, {"POST", "/s3/execute"}, {"POST", ""}} {
		require.Equal(t, 401, request(route[0], route[1], "", "{}").Code)
		require.Equal(t, 403, request(route[0], route[1], token, "{}").Code)
	}
}

func TestS3ScheduleRestartAndOverlap(t *testing.T) {
	dir := t.TempDir()
	m := newS3Manager(dir, func() bool { return true }, func(context.Context) error { return nil })
	require.False(t, m.status().Enabled)
	require.Nil(t, m.timer)
	require.NoError(t, m.save(s3Schedule{Enabled: true, Cron: "0 2 * * *"}))
	require.True(t, m.status().Enabled)
	next := m.status().NextRunUTC
	require.NotNil(t, next)
	require.Equal(t, time.UTC, next.Location())
	require.Equal(t, 2, next.Hour())
	m.timer.Stop()
	data, err := os.ReadFile(filepath.Join(dir, scheduleFile))
	require.NoError(t, err)
	require.JSONEq(t, `{"Enabled":true,"Cron":"0 2 * * *"}`, string(data))
	run := make(chan error, 1)
	restarted := newS3Manager(dir, func() bool { return true }, func(context.Context) error { return <-run })
	require.True(t, restarted.status().Enabled)
	require.NotNil(t, restarted.timer)
	expected := restarted.status().NextRunUTC
	restarted.timer.Stop()
	restarted.tick(expected)
	require.True(t, restarted.status().Running)
	require.ErrorIs(t, restarted.start(), errBusy)
	require.False(t, restarted.acquire())
	run <- errors.New("not-a-secret")
	require.Eventually(t, func() bool { return !restarted.status().Running }, time.Second, time.Millisecond)
	require.True(t, restarted.status().Failed)
	require.NotContains(t, restarted.status().Error, "not-a-secret")
	require.NotNil(t, restarted.status().TimestampUTC)
	require.NoError(t, restarted.save(s3Schedule{}))
	require.Nil(t, restarted.timer)
	require.Nil(t, restarted.status().NextRunUTC)
	restarted.tick(expected)
	require.False(t, restarted.status().Running)
	require.True(t, restarted.acquire())
	require.ErrorIs(t, restarted.start(), errBusy)
	restarted.release()
	require.NoError(t, restarted.start())
	run <- nil
	require.Eventually(t, func() bool { return !restarted.status().Running }, time.Second, time.Millisecond)
	require.False(t, restarted.status().Failed)
	require.Empty(t, restarted.status().Error)
}

func TestS3FailedSaveKeepsSchedule(t *testing.T) {
	dir := t.TempDir()
	m := newS3Manager(dir, func() bool { return true }, func(context.Context) error { return nil })
	require.NoError(t, m.save(s3Schedule{Enabled: true, Cron: "0 2 * * *"}))
	defer m.timer.Stop()
	active := m.status().NextRunUTC
	require.ErrorIs(t, m.save(s3Schedule{Enabled: true, Cron: "TZ=broken"}), errSchedule)
	require.Same(t, active, m.status().NextRunUTC)
	m.filename = filepath.Join(dir, "missing", scheduleFile)
	require.Error(t, m.save(s3Schedule{}))
	require.True(t, m.status().Enabled)
	require.Same(t, active, m.status().NextRunUTC)
}

func TestS3InvalidPersistedSchedule(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, scheduleFile), []byte(`{"Enabled":true,"Cron":"not-a-secret"}`), 0600))
	m := newS3Manager(dir, func() bool { return true }, func(context.Context) error { return nil })
	require.Nil(t, m.timer)
	require.False(t, m.status().Enabled)
	require.True(t, m.status().ScheduleError)
	require.NoError(t, m.save(s3Schedule{}))
	require.False(t, m.status().ScheduleError)
}
