package backup

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/pkg/errors"
	"github.com/portainer/portainer/api/archive"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/sirupsen/logrus"
)

var filesToBackup = []string{
	"certs",
	"compose",
	"config.json",
	"custom_templates",
	"edge_jobs",
	"edge_stacks",
	"extensions",
	"portainer.key",
	"portainer.pub",
	"tls",
}

var errSecretFile = errors.New("cannot safely exclude a runtime secret from the backup")

// CreateBackupArchive returns a tar.gz archive, encrypted if password is set.
func CreateBackupArchive(password string, gate *offlinegate.OfflineGate, datastore dataservices.DataStore, filestorePath string) (string, error) {
	return createBackupArchive(password, gate, datastore, filestorePath)
}

func createBackupArchive(password string, gate *offlinegate.OfflineGate, datastore dataservices.DataStore, filestorePath string, secrets ...os.FileInfo) (string, error) {
	// Protect both local downloads and S3 uploads, including a rotated S3 file.
	for _, name := range []string{os.Getenv(s3ConfigEnv), strings.TrimSpace(os.Getenv("PORTAINER_AUDIT_LOKI_BEARER_TOKEN_FILE"))} {
		if name == "" {
			continue
		}
		info, err := os.Stat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", errSecretFile
		}
		secrets = append(secrets, info)
	}
	unlock := gate.Lock()
	defer unlock()

	parent := filepath.Join(filestorePath, "backup")
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", errors.Wrap(err, "Failed to create backup dir")
	}
	backupDirPath, err := os.MkdirTemp(parent, time.Now().Format("2006-01-02_15-04-05_"))
	if err != nil {
		return "", errors.Wrap(err, "Failed to create backup dir")
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(backupDirPath)
		}
	}()

	{
		// new export
		exportFilename := path.Join(backupDirPath, fmt.Sprintf("export-%d.json", time.Now().Unix()))

		err := datastore.Export(exportFilename)
		if err != nil {
			logrus.WithError(err).Debugf("failed to export to %s", exportFilename)
		} else {
			logrus.Debugf("exported to %s", exportFilename)
		}
	}

	if err := backupDb(backupDirPath, datastore); err != nil {
		return "", errors.Wrap(err, "Failed to backup database")
	}

	for _, filename := range filesToBackup {
		err := copyBackupPath(filepath.Join(filestorePath, filename), backupDirPath, secrets)
		if err != nil {
			return "", errors.Wrap(err, "Failed to create backup file")
		}
	}

	archivePath, err := archive.TarGzDir(backupDirPath)
	if err != nil {
		return "", errors.Wrap(err, "Failed to make an archive")
	}

	if password != "" {
		archivePath, err = encrypt(archivePath, password)
		if err != nil {
			return "", errors.Wrap(err, "Failed to encrypt backup with the password")
		}
	}

	complete = true
	return archivePath, nil
}

// Check the opened file, including bind mounts and hard links to the runtime secret.
func copyBackupPath(src, dst string, secrets []os.FileInfo) error {
	if len(secrets) == 0 {
		return filesystem.CopyPath(src, dst)
	}
	return filepath.Walk(src, func(name string, info os.FileInfo, err error) error {
		if err != nil {
			if name == src && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(name)
		if err != nil {
			return err
		}
		defer in.Close()
		actual, err := in.Stat()
		if err != nil || !os.SameFile(actual, info) {
			return errSecretFile
		}
		for _, secret := range secrets {
			if os.SameFile(actual, secret) {
				return errSecretFile
			}
		}
		relative, err := filepath.Rel(filepath.Dir(src), name)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, relative)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

func backupDb(backupDirPath string, datastore dataservices.DataStore) error {
	backupWriter, err := os.Create(filepath.Join(backupDirPath, datastore.GetDatabaseFileName()))
	if err != nil {
		return err
	}
	if err = datastore.BackupTo(backupWriter); err != nil {
		backupWriter.Close()
		return err
	}
	return backupWriter.Close()
}

func encrypt(path string, passphrase string) (string, error) {
	in, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer in.Close()

	outFileName := fmt.Sprintf("%s.encrypted", path)
	out, err := os.Create(outFileName)
	if err != nil {
		return "", err
	}

	err = encryptArchive(in, out, passphrase)
	closeErr := out.Close()
	if err != nil {
		return "", err
	}
	return outFileName, closeErr
}

func encryptArchive(in io.Reader, out io.Writer, passphrase string) error {
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	// Bound scrypt memory to 64 MiB on small Hub instances.
	recipient.SetWorkFactor(16)
	writer, err := age.Encrypt(out, recipient)
	if err != nil {
		return err
	}
	if _, err := io.Copy(writer, in); err != nil {
		return err
	}
	return writer.Close()
}
