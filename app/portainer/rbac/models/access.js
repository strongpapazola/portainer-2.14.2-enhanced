import { RoleTypes } from './role';

export default function AccessViewerPolicyModel(policy, endpoint, roles, group, team) {
  this.EndpointId = endpoint.Id;
  this.EndpointName = endpoint.Name;
  this.RoleId = policy.RoleId || RoleTypes.STANDARD;
  const role = roles[this.RoleId] || { Name: 'Access denied', Priority: Number.MAX_SAFE_INTEGER };
  this.RoleName = role.Name;
  this.RolePriority = role.Priority;
  if (group) {
    this.GroupId = group.Id;
    this.GroupName = group.Name;
  }
  if (team) {
    this.TeamId = team.Id;
    this.TeamName = team.Name;
  }
  this.AccessLocation = group ? 'environment group' : 'environment';
}
