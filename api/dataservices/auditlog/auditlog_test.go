package auditlog_test

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices/auditlog"
	"github.com/portainer/portainer/api/datastore"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestAuditLogPersistenceAndRetention(t *testing.T) {
	t.Setenv("PORTAINER_AUDIT_RETENTION_DAYS", "")
	_, store, cleanup := datastore.MustNewTestStore(true, true)
	defer cleanup()
	cutoff := time.Now().Add(-auditlog.Retention).Unix()
	for i := 0; i < 4; i++ {
		require.NoError(t, store.AuditLog().Create(&portainer.AuditLog{Timestamp: cutoff - 100}))
	}
	require.NoError(t, store.AuditLog().Create(&portainer.AuditLog{Username: "retained"}))
	require.NoError(t, store.Close())
	_, err := store.Open()
	require.NoError(t, err)
	events, err := store.AuditLog().AuditLogs()
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, "retained", events[0].Username)
	require.NoError(t, store.AuditLog().DeleteBefore(cutoff))
	conn := store.GetConnection()
	for i := 1; i <= 4; i++ {
		require.Error(t, conn.GetObject(auditlog.BucketName, conn.ConvertToKey(i), &portainer.AuditLog{}))
	}
	require.NoError(t, conn.CreateObjectWithSetSequence(auditlog.BucketName, auditlog.MaxEvents+4, &portainer.AuditLog{ID: 0}))
	newest := &portainer.AuditLog{Username: "new"}
	require.NoError(t, store.AuditLog().Create(newest))
	require.Equal(t, auditlog.MaxEvents+5, newest.ID)
	events, err = store.AuditLog().AuditLogs()
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, "new", events[0].Username)
}

func TestAuditLogConfiguredRetention(t *testing.T) {
	for _, tc := range []struct {
		value string
		days  int
	}{
		{"", 7}, {"0", 7}, {"-1", 7}, {"invalid", 7}, {"366", 7}, {"1", 1}, {"30", 30}, {"365", 365},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("PORTAINER_AUDIT_RETENTION_DAYS", tc.value)
			_, store, cleanup := datastore.MustNewTestStore(true, false)
			defer cleanup()
			logs := store.AuditLog()
			ttl := time.Duration(tc.days) * 24 * time.Hour
			require.Equal(t, ttl, logs.Retention())
			cutoff := time.Now().Add(-ttl).Unix()
			for _, timestamp := range []int64{cutoff - 60, cutoff + 60} {
				require.NoError(t, logs.Create(&portainer.AuditLog{Timestamp: timestamp}))
			}
			events, err := logs.AuditLogs()
			require.NoError(t, err)
			require.Len(t, events, 1)
			require.Equal(t, cutoff+60, events[0].Timestamp)
		})
	}
}
