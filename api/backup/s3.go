package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/offlinegate"
)

// Only the file path belongs in container metadata, which may be snapshotted.
const s3ConfigEnv = "PORTAINER_BACKUP_S3_FILE"

// Only these fixed errors may leave the uploader. Transport, signer and
// configuration errors can include credentials, paths or server responses.
var (
	ErrS3Config  = errors.New("S3 backup configuration is missing or invalid")
	ErrS3Archive = errors.New("Could not create the encrypted backup")
	ErrS3Upload  = errors.New("S3 upload failed. Check TLS, region, bucket and write permissions")
	ErrS3Timeout = errors.New("S3 upload timed out")
)

type S3 struct {
	DataDir   string
	Gate      *offlinegate.OfflineGate
	Store     dataservices.DataStore
	transport http.RoundTripper
}

// The destination and all secrets belong to the same operator-controlled
// file. An API caller cannot redirect a signed request to another origin.
type s3Config struct {
	Endpoint, Region, Bucket, Prefix                     string
	AccessKeyID, SecretAccessKey, SessionToken, Password string
}

var (
	regionPattern = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")
	bucketPattern = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
	prefixPattern = regexp.MustCompile("^[a-zA-Z0-9_./-]{0,900}$")
)

func (c *s3Config) valid() bool {
	if !regionPattern.MatchString(c.Region) || !bucketPattern.MatchString(c.Bucket) ||
		strings.Contains(c.Bucket, "..") || net.ParseIP(c.Bucket) != nil ||
		!prefixPattern.MatchString(c.Prefix) || strings.HasPrefix(c.Prefix, "/") {
		return false
	}
	for _, part := range strings.Split(c.Prefix, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	if strings.TrimSpace(c.Password) == "" || strings.TrimSpace(c.AccessKeyID) == "" ||
		strings.TrimSpace(c.SecretAccessKey) == "" || strings.ContainsAny(c.AccessKeyID+c.SessionToken, "\r\n") {
		return false
	}
	if c.Endpoint == "" {
		c.Endpoint = "https://s3." + c.Region + ".amazonaws.com"
	}
	u, err := url.Parse(c.Endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(u.Path == "" || u.Path == "/") && !strings.ContainsAny(c.Endpoint, "?#")
}

func (s *S3) config() (*s3Config, os.FileInfo) {
	name := os.Getenv(s3ConfigEnv)
	if !filepath.IsAbs(name) {
		return nil, nil
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, nil
	}
	root, err := filepath.Abs(s.DataDir)
	if err != nil {
		return nil, nil
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, nil
	}
	const maxSize = 64 * 1024
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil, nil
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, nil
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, nil
	}
	var config s3Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&config) != nil || dec.Decode(new(interface{})) != io.EOF || !config.valid() {
		return nil, nil
	}
	return &config, info
}

func (s *S3) Configured() bool {
	config, _ := s.config()
	return config != nil
}

// Run reloads the mounted secret for each backup so it can be rotated in place.
func (s *S3) Run(ctx context.Context) error {
	config, info := s.config()
	if config == nil {
		return ErrS3Config
	}
	filename, err := createBackupArchive(config.Password, s.Gate, s.Store, s.DataDir, info)
	if err != nil {
		return ErrS3Archive
	}
	defer os.RemoveAll(filepath.Dir(filename))

	file, err := os.Open(filename)
	if err != nil {
		return ErrS3Archive
	}
	defer file.Close()
	h := sha256.New()
	size, err := io.Copy(h, file)
	if err != nil || size == 0 || size > 5<<30 {
		return ErrS3Archive
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return ErrS3Archive
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	key := "portainer-backup_" + now.Format("20060102T150405.000000000Z") + ".tar.gz.encrypted"
	target := strings.TrimSuffix(config.Endpoint, "/") + "/" + path.Join(config.Bucket, config.Prefix, key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, file)
	if err != nil {
		return ErrS3Config
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	hash := hex.EncodeToString(h.Sum(nil))
	req.Header.Set("X-Amz-Content-Sha256", hash)
	creds := aws.Credentials{AccessKeyID: config.AccessKeyID, SecretAccessKey: config.SecretAccessKey, SessionToken: config.SessionToken}
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if signer.SignHTTP(ctx, creds, req, hash, "s3", config.Region, now) != nil {
		return ErrS3Upload
	}
	client := &http.Client{
		Transport:     s.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ErrS3Timeout
		}
		return ErrS3Upload
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ErrS3Upload
	}
	return nil
}
