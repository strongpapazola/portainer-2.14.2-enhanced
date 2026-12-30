# Environment roles and audit history

Portainer CE includes built-in and custom roles in this fork. A global administrator assigns users
or teams under **Environments > Manage access** or **Groups > Manage access**.
Use **Users > Roles** to inspect the effective assignment. The next request uses
the current database policy, including for existing JWTs and API keys. Existing
streams and terminal sessions stay open until disconnected.

| RoleId | Role | Scope |
| --- | --- | --- |
| 1 | Environment administrator | Docker resources and stacks in that environment, plus Kubernetes system namespace settings. Treat this as highly privileged access to the host. |
| 3 | Standard user | Existing CE workload management and resource restrictions. Default for new grants and legacy grants with a missing or zero role. |
| 5 | Operator | Helpdesk reads plus Docker start, stop, restart, pause, unpause and Kubernetes apps/v1 deployment, statefulset and replicaset scale subresources. |
| 2 | Helpdesk | Read assigned resources and workload logs. |
| 4 | Read-only user | Read assigned resources without workload logs. |

Direct user grants on an environment take precedence, followed by user grants
on its group, team grants on the environment, then team grants on its group.
When several teams apply at the same level, the most restrictive role wins
in the order shown from bottom to top. Unknown roles fail closed. Review old
nonzero assignments before rollout, particularly role 1.

The HTTP API enforces the restrictions. Existing UI actions can still appear
and return HTTP 403. Kubernetes keeps the user's existing service account and
namespace restrictions. No environment role grants global administration.
Restricted roles cannot download stack files, open Docker or kubectl shells,
or read raw Kubernetes Secrets. Only an explicit pod exec grant opens the
scoped pod console. Aggregated lists omit Kubernetes Secret entries for
restricted users. Workload metadata, configuration and logs can themselves
contain sensitive data. Grant these reads accordingly.

Legacy Docker resource controls have no reliable environment ID. A user with
any restricted grant needs an administrator to edit those unscoped ACLs.
Environment roles do not govern direct access to Docker or Kubernetes outside
Portainer, existing bearer webhooks, or independent scheduled jobs.

## Custom roles

A global administrator can create, edit and delete roles in **Users > Roles**.
Every custom role starts with Read-only access. Select Docker container start,
stop, restart, pause and resume individually, Docker container, service or task
logs, Kubernetes pod logs and Kubernetes workload scaling. The scaling action
covers the apps/v1 scale subresource of Deployments, StatefulSets and ReplicaSets.
All permissions on a custom role remain subject to existing resource controls.
When several teams apply at the same scope and a custom role participates,
only actions present in all of their roles survive.

Use `GET /api/roles` and `POST /api/roles`, then `PUT` or `DELETE /api/roles/{id}`.
The create and replace payload has `Name`, `Description` and an `Actions` array.
For example, `{"Name":"Scaler","Actions":["KubernetesWorkloadScale"]}` allows
scale without pod logs. Names are unique ignoring case. Built-in roles cannot
be changed. Remove environment and group grants before deleting a role.
Remove namespace assignments first as well. A deleted role ID in a cluster
ConfigMap denies access until the assignment is removed or replaced.

### Kubernetes workload actions

Each action must survive both the environment and namespace grants. The Hub
uses the endpoint and namespace in the request path for workload operations.
Kubernetes validates the resource body against that path. The workload
controllers are `apps/v1` Deployments, StatefulSets, DaemonSets and ReplicaSets
and `batch/v1` Jobs and CronJobs.

| Custom role action | Hub operation | Additional namespaced Kubernetes permission |
| --- | --- | --- |
| `KubernetesWorkloadCreate` | POST to a controller collection | `create` on controllers |
| `KubernetesWorkloadEdit` | PUT or JSON, merge or strategic merge PATCH on one controller | `update`, `patch` on controllers |
| `KubernetesWorkloadDelete` | DELETE one named controller | `delete` on controllers |
| `KubernetesWorkloadRestart` | **Applications > Redeploy** sends one bodyless DELETE per managed pod | `create` on `pods/eviction` |
| `KubernetesPodExec` | **Applications > Containers > Console** uses `GET /api/websocket/pod` with one endpoint, namespace, pod and container | `create` on `pods/exec` |

Use **Add application with form**, **Edit this application** and **Remove** for
simple controller operations. The form may also try to change a Service, Ingress,
volume or autoscaler. Those operations, stacks, Helm writes, server-side apply,
standalone pod writes and collection deletion remain outside these grants.
A multi-resource operation can partially succeed. Use the namespaced API for
individual controller operations, including kinds the form does not expose.

For restricted users the Hub verifies the pod's controller reference
(ReplicaSet, StatefulSet or DaemonSet), then submits a `policy/v1` eviction
with UID and resource version preconditions using the user's service account.
A disruption budget, a concurrent change or a cluster without `policy/v1`
evictions can block a restart. No direct pod deletion fallback occurs.
Redeploy may interrupt service. Native Kubernetes RBAC cannot limit eviction
to managed pods or exec to a particular container. The Hub rejects raw exec,
attach, port forwarding and eviction requests from restricted users.

**Treat workload creation, editing and pod exec as arbitrary code execution.**
A pod can mount namespace Secrets or run under a powerful service account.
A console user can read mounted credentials and use the pod's network access.
Privileged containers and host mounts can expose the node and other workloads.
Editing a controller can also change replicas or trigger a rollout without a
separate scale or restart grant. Use isolated namespaces, least-privilege
service accounts and admission policies that restrict pod security, mounts
and service account selection. Keep the default namespace restricted where
an implicit environment grant would be unsafe.

## Kubernetes namespace access

A global administrator opens **Kubernetes > Namespaces > Manage access**.
Select existing environment users or teams, choose a role and create access.
Use **Save role changes** to apply edits. Namespace access defaults to Read-only
in the form. Inherit environment role preserves legacy grants with RoleId 0.
The namespace grant is capped by the environment grant. Direct user grants
override team grants within the namespace. The default namespace still follows
the environment's Restrict default namespace setting. The portainer namespace
is reserved for administrators.

The admin-only `GET` and `PUT /api/kubernetes/{id}/namespaces/{name}/access`
API reads or replaces one namespace. Both UserAccessPolicies and TeamAccessPolicies
are required on PUT. Assignments live in the existing portainer-config ConfigMap.
Hub authorization uses the current policy on each request. The service account
is reconciled on the next authorized use after a permission change. Restricted
users receive a dedicated namespaced Role and RoleBinding with read access
and the selected actions. Only full users retain the `edit` binding. The Hub
filters namespace lists and rejects cross-namespace workload collections for
non-admins. The unscoped kubectl shell is reserved for global administrators.
Existing streams and native grants from other Kubernetes administrators
are outside this reconciliation.
Back up cluster policies separately from the Hub database. Before rollback,
review grants that an older Hub would interpret as unrestricted namespace edits.

## Audit history

Global administrators can open **Authentication logs** and **Activity Logs**.
The history covers login attempts, logout, authenticated HTTP requests,
denied requests and webhook invocations. Page aggregation records one external
request. HTTP status describes the outer response, not every nested read or
command in a terminal. The remote IP is the connected peer, often a reverse
proxy. Query strings, bodies, headers and webhook tokens are excluded.

The audit bucket holds at most 10,000 events across both views. Set
`PORTAINER_AUDIT_RETENTION_DAYS` to an integer from 1 through 365 to change
the retention window. Missing or invalid values default to seven days.
The cap still applies. Expired entries are hidden immediately and pruned
on startup and hourly. Copies in backups have their own lifetime.
Storage errors are reported in the server logs and do not roll back operations.
This is local request history. It provides no tamper-proof external archive.

Use the admin-only `GET /api/audit/logs` API with optional `type` (auth or
activity), `result` (success or failure), `keyword`, `from` and `to` (Unix
seconds inclusive), `page` (starts at 1) and `limit` (1 to 100). Results are
newest first. `format=csv` exports all filtered rows with UTC timestamps.

## Optional Loki export

Set `PORTAINER_AUDIT_LOKI_URL` to a full push URL or a base URL to use
`/loki/api/v1/push`. Prefer HTTPS because records include usernames, IPs
and resource paths. Bearer authentication requires HTTPS. Mount a read-only
token file outside `/data` and set `PORTAINER_AUDIT_LOKI_BEARER_TOKEN_FILE`
to its path. Restart the Hub to reload the configuration. The exporter
rejects redirects, credentials in the URL and query parameters. Missing URLs
or invalid settings leave export disabled.

The Hub sends new events asynchronously in batches of up to 64 with a
five-second timeout. The in-memory queue holds 256 events. Failed requests
are not retried. Queued records can be lost on shutdown. Local retention
and writes are independent of delivery. Both audit views and the JSON API
show `retentionDays` and, when export is enabled, Loki event counters
(`loki.sent`, `loki.failed`, `loki.dropped`) since the last Hub restart.
