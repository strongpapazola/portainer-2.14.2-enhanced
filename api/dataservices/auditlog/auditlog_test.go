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
