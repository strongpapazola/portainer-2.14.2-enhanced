package backup

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/stretchr/testify/require"
)

func TestBackupEncryptionAndLegacyReader(t *testing.T) {
	data := bytes.Repeat([]byte("test backup"), 14000)
	path := filepath.Join(t.TempDir(), "archive")
	require.NoError(t, os.WriteFile(path, data, 0600))
	makeArchive := func() []byte {
		p, err := encrypt(path, "passphrase")
		require.NoError(t, err)
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		return b
	}
	first, second := makeArchive(), makeArchive()
	require.False(t, bytes.Equal(first, second))
	require.True(t, bytes.HasPrefix(first, []byte("age-encryption.org/v1")))
	second[len(second)-1] ^= 1
	for _, b := range [][]byte{first[:len(first)-1], second} {
		r, err := decrypt(bytes.NewReader(b), "passphrase")
		if err == nil {
			_, err = io.Copy(io.Discard, r)
		}
		require.Error(t, err)
	}
	var legacy bytes.Buffer
	require.NoError(t, crypto.AesEncrypt(bytes.NewReader(data), &legacy, []byte("passphrase")))
	r, err := decrypt(&legacy, "passphrase")
	require.NoError(t, err)
	plain, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, data, plain)
}

func TestEncryptedDBBackupRestoresThroughRestart(t *testing.T) {
	_, src, cleanup := datastore.MustNewTestStore(true, true)
	defer cleanup()
	user := portainer.User{Username: "backup-user", Role: portainer.StandardUserRole}
	require.NoError(t, src.User().Create(&user))
	gate := offlinegate.NewOfflineGate()
	p, err := CreateBackupArchive("passphrase", gate, src, src.GetConnection().GetStorePath())
	require.NoError(t, err)
	data, err := os.ReadFile(p)
	require.NoError(t, err)
	_, dst, closeDst := datastore.MustNewTestStore(true, true)
	defer closeDst()
	dir := dst.GetConnection().GetStorePath()
	stopped := false
	stop := func() { stopped = true }
	require.Error(t, RestoreArchive(bytes.NewReader(data[:len(data)-1]), "passphrase", dir, gate, dst, stop))
	require.False(t, stopped)
	require.NoError(t, RestoreArchive(bytes.NewReader(data), "passphrase", dir, gate, dst, stop))
	require.True(t, stopped)
	require.FileExists(t, filepath.Join(dir, boltdb.EncryptedDatabaseFileName))
	require.NoFileExists(t, filepath.Join(dir, boltdb.DatabaseFileName))
	fresh, err := dst.Open()
	require.NoError(t, err)
	require.False(t, fresh)
	got, err := dst.User().UserByUsername(user.Username)
	require.NoError(t, err)
	require.Equal(t, user.ID, got.ID)
}
