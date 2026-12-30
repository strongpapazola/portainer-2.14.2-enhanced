# OAuth team membership

In **Settings > Authentication > OAuth**, turn on **Automatic team membership** to synchronize users at each successful OAuth login. Use a provider-controlled, immutable user identifier and a group claim that users cannot edit. Configure HTTPS access token and resource URLs directly. Portainer rejects redirects for these requests while mapping is enabled.

Enter the exact top-level UserInfo claim name, such as `groups`. Add one or more mappings to existing teams. The following example maps the provider's `engineering` and `engineering-east` groups to team 7. A user in both groups gets a single membership. Include these fields inside the existing `OAuthSettings` object when updating settings through the admin API.

```json
{
  "OAuthAutoMapTeamMemberships": true,
  "TeamMemberships": {
    "OAuthClaimName": "groups",
    "OAuthClaimMappings": [
      { "ClaimValRegex": "engineering(-east)?", "Team": 7 }
    ]
  }
}
```

- Portainer reads the username and groups from the same authenticated UserInfo response. Request the scope your provider requires to return group information. Claims present only in an ID token, access token or login request do not apply.
- The claim can be a string, an array of strings or repeated form fields. Patterns use Go regular expressions and match each entire group name. The matching is case sensitive by default.
- Up to 100 mappings are supported. Claim names and patterns can each contain up to 256 bytes. A claim can contain up to 1,024 nonblank group names of up to 512 bytes each, with no control characters. UserInfo responses are limited to 1 MiB.
- New accounts require automatic user provisioning and always start as standard users. Mappings apply to existing accounts too. Each new grant has the member role. Check the environment and namespace permissions of each target team before enabling mapping.
- Missing, invalid or unmatched claims confer no team memberships. On the next OAuth login, Portainer removes previous automatic grants that no longer match. It keeps existing manual and default-team memberships, including manual memberships in a mapped team. A promotion or reassignment observed at login becomes a manual grant.
- Turning off mapping revokes outstanding automatic grants at each user's next OAuth login. The default team applies only when creating accounts with mapping off. A failed provider request or failed membership update prevents a new session. No background job changes existing sessions.
- Deleting a team removes its memberships and all mappings to it. If this removes the last active mapping, Portainer turns off automatic team membership and clears the previously inactive default team. Select a new default explicitly if new accounts should join one. If a team is already missing, the next OAuth login revokes any stale automatic grant even when the user's groups still match.
