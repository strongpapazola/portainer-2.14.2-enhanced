package registries

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/docker/distribution/registry/client/auth/challenge"
	httperror "github.com/portainer/libhttp/error"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/crypto"
)

const maxRegistryPageBytes = 64 << 10

type registryClient struct {
	base               url.URL
	client             http.Client
	username, password string
}

// Only fixed messages cross the API boundary. libhttp also logs and returns Err.
func registryError(status int, message string) *httperror.HandlerError {
	return &httperror.HandlerError{StatusCode: status, Message: message}
}

func upstreamError(status int) *httperror.HandlerError {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return registryError(http.StatusForbidden, "Registry denied access. Check the stored credentials and permissions.")
	case http.StatusNotFound:
		return registryError(http.StatusNotFound, "Registry resource or API not found")
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return registryError(http.StatusMethodNotAllowed, "Registry does not support this operation")
	case http.StatusTooManyRequests:
		return registryError(http.StatusTooManyRequests, "Registry rate limit reached")
	default:
		return registryError(http.StatusBadGateway, "Unable to get a valid registry response. Check the registry URL and TLS settings.")
	}
}

func registryURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || strings.ContainsAny(raw, "%?#\\") || u.User != nil ||
		(u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, false
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, u.Path == "" || path.Clean(u.Path) == u.Path
}

func newRegistryClient(registry *portainer.Registry) (*registryClient, *httperror.HandlerError) {
	if registry.Type != portainer.CustomRegistry {
		return nil, registryError(http.StatusBadRequest, "Browsing requires a custom Docker Registry v2 registry")
	}
	auth, username, password := registry.Authentication, registry.Username, registry.Password
	var settings portainer.TLSConfiguration
	scheme := "https"
	management := registry.ManagementConfiguration
	if management != nil {
		settings = management.TLSConfig
		auth, username, password = management.Authentication, management.Username, management.Password
		if !settings.TLS {
			scheme = "http"
		}
	}
	raw := registry.URL
	if !strings.Contains(raw, "://") {
		raw = scheme + "://" + raw
	}
	base, ok := registryURL(raw)
	if !ok || (management != nil && base.Scheme != scheme) {
		return nil, registryError(http.StatusBadRequest, "Invalid registry URL or conflicting TLS settings")
	}
	config, err := crypto.CreateTLSConfigurationFromDisk(settings.TLSCACertPath, settings.TLSCertPath, settings.TLSKeyPath, settings.TLSSkipVerify)
	if err != nil || (settings.TLSCertPath == "") != (settings.TLSKeyPath == "") {
		return nil, registryError(http.StatusBadRequest, "Invalid registry TLS configuration")
	}
	config.MinVersion = tls.VersionTLS12
	c := &registryClient{base: *base, client: http.Client{
		Transport:     &http.Transport{TLSClientConfig: config, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if auth {
		c.username, c.password = username, password
	}
	return c, nil
}

func (c *registryClient) send(ctx context.Context, method string, target url.URL, accept, token string) (*http.Response, *httperror.HandlerError) {
	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return nil, upstreamError(0)
	}
	req.Header.Set("Accept", accept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if c.username != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, upstreamError(0)
	}
	return resp, nil
}

func readRegistryBody(resp *http.Response, limit int64) ([]byte, *httperror.HandlerError) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, upstreamError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, upstreamError(0)
	}
	return body, nil
}

// Never send registry credentials or client certificates to a different origin.
// Derive scope from the operation, not from the untrusted challenge.
func (c *registryClient) bearerToken(ctx context.Context, challengeParams map[string]string, scope string) (string, *httperror.HandlerError) {
	realm, ok := registryURL(challengeParams["realm"])
	if !ok || realm.Scheme != c.base.Scheme || !strings.EqualFold(realm.Host, c.base.Host) {
		return "", upstreamError(http.StatusUnauthorized)
	}
	params := url.Values{"scope": {scope}}
	if service := challengeParams["service"]; service != "" {
		params.Set("service", service)
	}
	target := c.base
	target.Path, target.RawQuery = realm.Path, params.Encode()
	resp, err := c.send(ctx, http.MethodGet, target, "application/json", "")
	if err != nil {
		return "", err
	}
	body, err := readRegistryBody(resp, maxRegistryPageBytes)
	if err != nil {
		return "", err
	}
	var result struct {
		Token       string
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &result) != nil {
		return "", upstreamError(0)
	}
	if result.Token == "" {
		result.Token = result.AccessToken
	}
	if result.Token == "" {
		return "", upstreamError(http.StatusUnauthorized)
	}
	return result.Token, nil
}

func (c *registryClient) do(ctx context.Context, method, resource string, query url.Values, accept, scope string) (*http.Response, *httperror.HandlerError) {
	target := c.base
	target.Path += "/v2/" + resource
	target.RawQuery = query.Encode()
	resp, err := c.send(ctx, method, target, accept, "")
	if err != nil {
		return nil, err
	}
	for _, auth := range challenge.ResponseChallenges(resp) {
		if auth.Scheme == "bearer" {
			resp.Body.Close()
			token, err := c.bearerToken(ctx, auth.Parameters, scope)
			if err != nil {
				return nil, err
			}
			return c.send(ctx, method, target, accept, token)
		}
	}
	return resp, nil
}
