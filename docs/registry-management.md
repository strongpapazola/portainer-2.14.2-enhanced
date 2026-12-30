# Browse a private Docker Registry v2

A Portainer administrator can open **Registries**, choose **Browse** next to a saved **Custom registry**, select a repository and then select a tag. Both lists have independent Previous and Next controls. The manifest panel shows the verified digest, media type and either the layer count and compressed layer bytes or the number of child manifests.

**Delete digest** removes the manifest and affects every tag in that repository pointing to it. Review the repository, tag and digest in the confirmation dialog. Deleting the manifest can break future pulls. The registry controls deletion permissions, garbage collection and when changes become visible.

Portainer checks the selected tag again before requesting deletion by SHA-256 digest. If the tag has moved, inspect it again. A missing or mismatched digest or an explicit read-only Allow header disables deletion. Some registries only report disabled deletion when they receive DELETE. A method refusal disables further attempts in the current browser view.

## Connection and permissions

Only Portainer administrators can use these routes. Environment access to a registry still controls ordinary image use. Provider-specific registries and anonymous Docker Hub do not support this browser.

The Portainer server connects to the saved registry URL. It uses saved management credentials and TLS settings if configured, otherwise it uses the registry's authentication settings and defaults to verified HTTPS for a bare host. A stored explicit scheme must agree with the management TLS setting. The existing registry form strips URL schemes. Changing a custom registry URL clears its management settings, including client certificate references. Re-enter the login credentials or disable authentication when changing the address. There is no automatic HTTP fallback. Plain HTTP and disabled certificate verification expose credentials to interception. Use verified TLS.

The browser supports Basic authentication and a single bearer challenge with an absolute token URL on the same scheme, host and port. Separate token hosts, redirects, URL credentials, encoded paths, query strings and fragments are rejected. Only the name, cursor and digest parameters shown below are accepted. Stored authentication data, token responses, upstream errors and raw manifests stay on the server.

## API

All paths are relative to `/api/registries/{id}`. Supply a saved Custom registry ID. URL-encode query values including slashes in repository names.

| Method and path | Query | Response |
| --- | --- | --- |
| `GET /repositories` | Optional `limit` and `last` | `items` and `next` |
| `GET /tags` | Required `repository`, optional `limit` and `last` | `items` and `next` |
| `GET /manifest` | Required `repository` and `tag` | `mediaType`, `digest`, `layers`, `size`, `manifests` and `canDelete` |
| `DELETE /manifest` | Required `repository`, `tag`, verified `digest` and `confirm=true` | HTTP 204 when accepted |

Page size defaults to 25 and ranges from 1 to 100. Pass the previous response's nonempty `next` as `last`. Portainer never follows registry pagination URLs. Older registries that ignore tag pagination work within the response size limit.

Each operation has a 15-second upstream deadline. Query strings are limited to 2 KiB, headers, token responses and list responses to 64 KiB each, and Docker schema 2 or OCI manifests and indexes to 2 MiB. HTTP 403 indicates an access denial, 405 an unsupported operation, 409 a changed tag, 415 an unsupported media type and 502 an invalid, oversized or unavailable upstream response.
