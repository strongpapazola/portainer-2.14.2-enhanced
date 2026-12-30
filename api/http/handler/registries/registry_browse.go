package registries

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	httperror "github.com/portainer/libhttp/error"
	"github.com/portainer/libhttp/request"
	"github.com/portainer/libhttp/response"
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
)

const (
	registryTimeout  = 15 * time.Second
	repoComponent    = `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`
	maxManifestBytes = 2 << 20
)

var (
	repoPattern   = regexp.MustCompile("^" + repoComponent + "(?:/" + repoComponent + ")*$")
	tagPattern    = regexp.MustCompile(`^[\w][\w.-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	nextLink      = regexp.MustCompile(`(?i);\s*rel="?next"?`)
	manifestTypes = []string{
		"application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.oci.image.index.v1+json",
	}
)

func validRepository(name string) bool { return len(name) <= 255 && repoPattern.MatchString(name) }

func (handler *Handler) browser(r *http.Request, allowed ...string) (*registryClient, url.Values, *httperror.HandlerError) {
	access, err := security.RetrieveRestrictedRequestContext(r)
	if err != nil || !access.IsAdmin {
		return nil, nil, registryError(http.StatusForbidden, "Registry management requires an administrator")
	}
	id, err := request.RetrieveNumericRouteVariableValue(r, "id")
	if err != nil || id <= 0 || len(r.URL.RawQuery) > 2048 {
		return nil, nil, registryError(http.StatusBadRequest, "Invalid registry request")
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, nil, registryError(http.StatusBadRequest, "Invalid registry query")
	}
	for key, values := range query {
		if len(values) != 1 || !containsString(allowed, key) {
			return nil, nil, registryError(http.StatusBadRequest, "Unexpected registry query parameter")
		}
	}
	registry, err := handler.DataStore.Registry().Registry(portainer.RegistryID(id))
	if err != nil {
		if handler.DataStore.IsErrObjectNotFound(err) {
			return nil, nil, registryError(http.StatusNotFound, "Registry not found")
		}
		return nil, nil, registryError(http.StatusInternalServerError, "Unable to load registry")
	}
	client, clientErr := newRegistryClient(registry)
	return client, query, clientErr
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if strings.TrimSpace(candidate) == value {
			return true
		}
	}
	return false
}

type registryPage struct {
	Items []string `json:"items"`
	Next  string   `json:"next"`
}

// registryBrowse reads a single catalog or tag page. The next cursor is derived
// from returned names only. Registry Link URLs are never followed.
func (handler *Handler) registryBrowse(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	collection := mux.Vars(r)["collection"]
	allowed := []string{"limit", "last"}
	if collection == "tags" {
		allowed = append(allowed, "repository")
	}
	client, query, err := handler.browser(r, allowed...)
	if err != nil {
		return err
	}
	limit := 25
	if query.Has("limit") {
		limit, _ = strconv.Atoi(query.Get("limit"))
	}
	last := query.Get("last")
	resource, scope, valid := "_catalog", "registry:catalog:*", validRepository
	if collection == "tags" {
		repo := query.Get("repository")
		if !validRepository(repo) {
			return registryError(http.StatusBadRequest, "Invalid repository name")
		}
		resource, scope, valid = repo+"/tags/list", "repository:"+repo+":pull", tagPattern.MatchString
	}
	if limit < 1 || limit > 100 || (last != "" && !valid(last)) {
		return registryError(http.StatusBadRequest, "Invalid registry page size or cursor")
	}
	// Request one extra item for registries that omit Link on paged responses.
	params := url.Values{"n": {strconv.Itoa(limit + 1)}}
	if last != "" {
		params.Set("last", last)
	}
	ctx, cancel := context.WithTimeout(r.Context(), registryTimeout)
	defer cancel()
	resp, err := client.do(ctx, http.MethodGet, resource, params, "application/json", scope)
	if err != nil {
		return err
	}
	body, err := readRegistryBody(resp, maxRegistryPageBytes)
	if err != nil {
		return err
	}
	var result map[string]json.RawMessage
	var items []string
	if json.Unmarshal(body, &result) != nil || json.Unmarshal(result[collection], &items) != nil {
		return upstreamError(0)
	}
	positions := make(map[string]int)
	for i, item := range items {
		if !valid(item) || positions[item] != 0 {
			return upstreamError(0)
		}
		positions[item] = i + 1
	}
	// Older Distribution registries ignore both n and last on tags/list.
	// Preserve the registry's own component-wise order for catalog cursors.
	if collection == "tags" {
		sort.Strings(items)
		items = items[sort.Search(len(items), func(i int) bool { return items[i] > last }):]
	} else {
		items = items[positions[last]:]
	}
	page := registryPage{Items: items}
	if items == nil {
		page.Items = []string{}
	} else if len(items) > limit {
		page.Items = items[:limit]
	}
	if len(page.Items) > 0 && (len(items) > limit || nextLink.MatchString(resp.Header.Get("Link"))) {
		page.Next = page.Items[len(page.Items)-1]
	}
	return response.JSON(w, page)
}

type manifestInfo struct {
	Digest    string `json:"digest"`
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Layers    int    `json:"layers"`
	Manifests int    `json:"manifests"`
	CanDelete bool   `json:"canDelete"`
}

func (client *registryClient) inspect(ctx context.Context, repo, tag string) (*manifestInfo, *httperror.HandlerError) {
	resp, err := client.do(ctx, http.MethodGet, repo+"/manifests/"+tag, nil, strings.Join(manifestTypes, ", "), "repository:"+repo+":pull")
	if err != nil {
		return nil, err
	}
	body, err := readRegistryBody(resp, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		SchemaVersion int
		MediaType     string
		Layers        []struct{ Size int64 }
		Manifests     []json.RawMessage
	}
	if json.Unmarshal(body, &manifest) != nil || manifest.SchemaVersion != 2 {
		return nil, upstreamError(0)
	}
	if manifest.MediaType == "" {
		manifest.MediaType = strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]
	}
	if !containsString(manifestTypes, manifest.MediaType) {
		return nil, registryError(http.StatusUnsupportedMediaType, "Unsupported registry manifest format")
	}
	info := &manifestInfo{MediaType: manifest.MediaType, Layers: len(manifest.Layers), Manifests: len(manifest.Manifests)}
	for _, layer := range manifest.Layers {
		if layer.Size < 0 || layer.Size > math.MaxInt64-info.Size {
			return nil, upstreamError(0)
		}
		info.Size += layer.Size
	}
	// A tag is mutable. Only a verified digest is a safe deletion target.
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	if resp.Header.Get("Docker-Content-Digest") == digest {
		info.Digest = digest
		allow := strings.Join(resp.Header.Values("Allow"), ",")
		info.CanDelete = allow == "" || containsString(strings.Split(allow, ","), http.MethodDelete)
	}
	return info, nil
}

// registryManifest resolves the selected tag again on DELETE before removing
// the confirmed digest. Never send a tag to the registry's DELETE endpoint.
func (handler *Handler) registryManifest(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	allowed := []string{"repository", "tag"}
	if r.Method == http.MethodDelete {
		allowed = append(allowed, "digest", "confirm")
	}
	client, query, err := handler.browser(r, allowed...)
	if err != nil {
		return err
	}
	repo, tag, digest := query.Get("repository"), query.Get("tag"), query.Get("digest")
	if !validRepository(repo) || !tagPattern.MatchString(tag) {
		return registryError(http.StatusBadRequest, "Invalid repository or tag")
	}
	if r.Method == http.MethodDelete && (query.Get("confirm") != "true" || !digestPattern.MatchString(digest)) {
		return registryError(http.StatusBadRequest, "Confirm the manifest digest before deletion")
	}
	ctx, cancel := context.WithTimeout(r.Context(), registryTimeout)
	defer cancel()
	info, err := client.inspect(ctx, repo, tag)
	if err != nil {
		return err
	}
	if r.Method == http.MethodGet {
		return response.JSON(w, info)
	}
	if !info.CanDelete {
		return registryError(http.StatusMethodNotAllowed, "Registry does not support verified digest deletion")
	}
	if info.Digest != digest {
		return registryError(http.StatusConflict, "Tag has changed. Inspect the new manifest before deleting.")
	}
	resp, err := client.do(ctx, http.MethodDelete, repo+"/manifests/"+digest, nil, "application/json", "repository:"+repo+":delete")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return upstreamError(resp.StatusCode)
	}
	return response.Empty(w)
}
