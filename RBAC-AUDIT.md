# Environment roles and audit history

This fork adds fixed roles to Portainer CE. A global administrator assigns users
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
Kubernetes Secrets. Aggregated configuration lists may show names and key
names. Workload metadata, configuration and logs can themselves contain
sensitive data. Access to these reads should be granted accordingly.

Legacy Docker resource controls have no reliable environment ID. A user with
any restricted grant needs an administrator to edit those unscoped ACLs.
Environment roles do not govern direct access to Docker or Kubernetes outside
Portainer, existing bearer webhooks, or independent scheduled jobs.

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
