package auditlog

import (
	"log"
	"os"
	"strconv"
	"time"

	portainer "github.com/portainer/portainer/api"
)

const (
	BucketName = "audit_logs"
	MaxEvents  = 10000
	Retention  = 7 * 24 * time.Hour
)

type Service struct {
	connection portainer.Connection
	retention  time.Duration
}

func NewService(connection portainer.Connection) (*Service, error) {
	if err := connection.SetServiceName(BucketName); err != nil {
		return nil, err
	}
	retention := Retention
	if raw := os.Getenv("PORTAINER_AUDIT_RETENTION_DAYS"); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 || days > 365 {
			log.Print("Invalid PORTAINER_AUDIT_RETENTION_DAYS, using seven days")
		} else {
			retention = time.Duration(days) * 24 * time.Hour
		}
	}
	return &Service{connection: connection, retention: retention}, nil
}

func (service *Service) Retention() time.Duration { return service.retention }

func (service *Service) AuditLogs() ([]portainer.AuditLog, error) {
	logs := make([]portainer.AuditLog, 0)
	cutoff := time.Now().Add(-service.retention).Unix()
	err := service.connection.GetAllWithJsoniter(BucketName, &portainer.AuditLog{}, func(value interface{}) (interface{}, error) {
		event := value.(*portainer.AuditLog)
		if event.Timestamp >= cutoff {
			logs = append(logs, *event)
		}
		return &portainer.AuditLog{}, nil
	})
	return logs, err
}

func (service *Service) Create(event *portainer.AuditLog) error {
	if event.Timestamp == 0 {
		event.Timestamp = time.Now().Unix()
	}
	// Reuse a bounded set of keys while retaining a monotonic event ID.
	return service.connection.CreateObject(BucketName, func(seq uint64) (int, interface{}) {
		event.ID = int(seq)
		return int(seq % MaxEvents), event
	})
}

func (service *Service) DeleteBefore(timestamp int64) error {
	// DeleteAllObjects decodes into interface{} and matches inside the write transaction.
	return service.connection.DeleteAllObjects(BucketName, func(value interface{}) (int, bool) {
		fields, ok := value.(map[string]interface{})
		if !ok {
			return 0, false
		}
		id, idOK := fields["id"].(float64)
		ts, timeOK := fields["timestamp"].(float64)
		return int(id) % MaxEvents, idOK && timeOK && int64(ts) < timestamp
	})
}
