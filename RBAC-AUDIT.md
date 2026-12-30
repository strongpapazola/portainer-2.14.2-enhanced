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
Restricted roles cannot open terminals, download stack files or read raw
Kubernetes Secrets. Restricted users see no Kubernetes Secret entries in aggregated lists. Workload metadata, configuration and logs can themselves contain
sensitive data. Access to these reads should be granted accordingly.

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
users receive a namespaced Role and RoleBinding without Secrets or exec.
Full users retain edit in their granted namespaces. The Hub filters namespace
lists and rejects cross-namespace workload collections for non-admins.
Use a namespace-specific pod console with full access. The unscoped kubectl
shell is reserved for global administrators. Existing streams and native grants
from other Kubernetes administrators are outside this reconciliation.
Back up cluster policies separately from the Hub database. Before rollback,
review grants that an older Hub would interpret as unrestricted namespace edits.

## Audit history

Global administrators can open **Authentication logs** and **Activity Logs**.
The history covers login attempts, logout, authenticated HTTP requests,
denied requests and webhook invocations. Page aggregation records one external
request. HTTP status describes the outer response, not every nested read or
command in a terminal. The remote IP is the connected peer, often a reverse
proxy. Query strings, bodies, headers and webhook tokens are excluded.

The audit bucket in the existing database keeps the latest 10,000 events
across both views for up to seven days. Expired entries are hidden immediately
and pruned on startup and hourly. Copies in backups have their own lifetime.
Storage errors are reported in the server logs and do not roll back operations.
This is local request history. It provides no tamper-proof external archive.

Use the admin-only `GET /api/audit/logs` API with optional `type` (auth or
activity), `result` (success or failure), `keyword`, `from` and `to` (Unix
seconds inclusive), `page` (starts at 1) and `limit` (1 to 100). Results are
newest first. `format=csv` exports all filtered rows with UTC timestamps.
