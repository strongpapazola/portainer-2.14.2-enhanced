package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T, name, endpoint string) {
	t.Helper()
	data, err := json.Marshal(map[string]string{
		"endpoint": endpoint, "bucket": "test-backups", "region": "us-east-1", "prefix": "hub/nightly",
		"accessKeyId": "fake-access", "secretAccessKey": "fake-secret", "sessionToken": "fake-session", "password": "fake-password",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(name, data, 0600))
	t.Setenv("PORTAINER_BACKUP_S3_FILE", name)
}

func TestS3EncryptedUpload(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "portainer.pub"), []byte("public-test"), 0600))
	_, store, closeStore := datastore.MustNewTestStore(true, false)
	defer closeStore()
	type upload struct {
		request *http.Request
		body    []byte
	}
	received := make(chan upload, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- upload{r, body}
	}))
	defer server.Close()
	writeConfig(t, filepath.Join(t.TempDir(), "credentials"), server.URL)
	s := S3{DataDir: dir, Gate: offlinegate.NewOfflineGate(), Store: store, transport: server.Client().Transport}
	require.True(t, s.Configured())
	require.NoError(t, s.Run(context.Background()))
	u := <-received
	require.Equal(t, "PUT", u.request.Method)
	require.Regexp(t, "^/test-backups/hub/nightly/portainer-backup_.*[.]tar[.]gz[.]encrypted$", u.request.URL.Path)
	require.Contains(t, u.request.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fake-access/")
	require.Contains(t, u.request.Header.Get("Authorization"), "/us-east-1/s3/aws4_request")
	require.Equal(t, "fake-session", u.request.Header.Get("X-Amz-Security-Token"))
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(u.body)), u.request.Header.Get("X-Amz-Content-Sha256"))
	require.Equal(t, int64(len(u.body)), u.request.ContentLength)
	require.False(t, bytes.HasPrefix(u.body, []byte{0x1f, 0x8b}))
	plain, err := decrypt(bytes.NewReader(u.body), "fake-password")
	require.NoError(t, err)
	restoreDir := t.TempDir()
	require.NoError(t, extractArchive(plain, restoreDir))
	key, err := os.ReadFile(filepath.Join(restoreDir, "portainer.pub"))
	require.NoError(t, err)
	require.Equal(t, "public-test", string(key))
	db, err := os.Stat(filepath.Join(restoreDir, "portainer.db"))
	require.NoError(t, err)
	require.Positive(t, db.Size())
	files, err := os.ReadDir(restoreDir)
	require.NoError(t, err)
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(restoreDir, file.Name()))
		require.NoError(t, err)
		require.False(t, bytes.Contains(data, []byte("fake-")))
	}
	leftovers, err := os.ReadDir(filepath.Join(dir, "backup"))
	require.NoError(t, err)
	require.Empty(t, leftovers)
}

func TestS3RejectsUnsafeConfigAndSecretAliases(t *testing.T) {
	dir := t.TempDir()
	s := S3{DataDir: dir, Gate: offlinegate.NewOfflineGate(), Store: testhelpers.NewDatastore()}
	t.Setenv("PORTAINER_BACKUP_S3_FILE", "")
	require.False(t, s.Configured())
	config := filepath.Join(t.TempDir(), "credentials")
	for _, endpoint := range []string{"http://example.test", "https://a:b@example.test", "https://example.test/?q", "https://example.test/path"} {
		writeConfig(t, config, endpoint)
		require.False(t, s.Configured())
	}
	writeConfig(t, config, "")
	require.True(t, s.Configured())
	for _, invalid := range []string{"", " ", "fake-password"} {
		data := strings.Replace(`{"region":"us-east-1","bucket":"test-bucket","accessKeyId":"fake-access","secretAccessKey":"fake-secret","password":"..."}`, "...", invalid, 1)
		if invalid == "fake-password" {
			data = strings.Replace(data, "fake-secret", "", 1)
		}
		require.NoError(t, os.WriteFile(config, []byte(data), 0600))
		require.False(t, s.Configured())
	}
	writeConfig(t, config, "")
	alias := filepath.Join(dir, "config.json")
	require.NoError(t, os.Link(config, alias))
	_, err := CreateBackupArchive("", s.Gate, s.Store, dir)
	require.Error(t, err)
	require.ErrorIs(t, s.Run(context.Background()), ErrS3Archive)
	t.Setenv("PORTAINER_BACKUP_S3_FILE", alias)
	require.False(t, s.Configured())
	symlink := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(alias, symlink))
	t.Setenv("PORTAINER_BACKUP_S3_FILE", symlink)
	require.False(t, s.Configured())
}

func TestBackupsRejectLokiTokenAlias(t *testing.T) {
	dir := t.TempDir()
	s := S3{DataDir: dir, Gate: offlinegate.NewOfflineGate(), Store: testhelpers.NewDatastore()}
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("fake-loki"), 0600))
	require.NoError(t, os.Link(token, filepath.Join(dir, "config.json")))
	t.Setenv("PORTAINER_AUDIT_LOKI_BEARER_TOKEN_FILE", token)
	t.Setenv(s3ConfigEnv, "")
	_, err := CreateBackupArchive("", s.Gate, s.Store, dir)
	require.Error(t, err)
	writeConfig(t, filepath.Join(t.TempDir(), "credentials"), "https://127.0.0.1:1")
	require.ErrorIs(t, s.Run(context.Background()), ErrS3Archive)
}

func TestS3UploadFailures(t *testing.T) {
	for _, code := range []int{307, 403, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/other" {
					t.Error("followed redirect")
				}
				w.Header().Set("Location", "/other")
				http.Error(w, "fake-secret", code)
			}))
			defer server.Close()
			name := filepath.Join(t.TempDir(), "config")
			writeConfig(t, name, server.URL)
			s := S3{DataDir: t.TempDir(), Gate: offlinegate.NewOfflineGate(), Store: testhelpers.NewDatastore(), transport: server.Client().Transport}
			require.Equal(t, ErrS3Upload, s.Run(context.Background()))
			files, err := os.ReadDir(filepath.Join(s.DataDir, "backup"))
			require.NoError(t, err)
			require.Empty(t, files)
			require.NoError(t, os.WriteFile(name, []byte("{}"), 0600))
			require.Equal(t, ErrS3Config, s.Run(context.Background()))
		})
	}
}

func TestS3TimeoutAndTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			t.Error("request was not canceled")
		}
	}))
	defer server.Close()
	writeConfig(t, filepath.Join(t.TempDir(), "config"), server.URL)
	s := S3{DataDir: t.TempDir(), Gate: offlinegate.NewOfflineGate(), Store: testhelpers.NewDatastore()}
	require.Equal(t, ErrS3Upload, s.Run(context.Background()))
	s.transport = server.Client().Transport
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.Equal(t, ErrS3Timeout, s.Run(ctx))
}
