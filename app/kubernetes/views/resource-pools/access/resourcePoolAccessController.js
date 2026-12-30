import angular from 'angular';
import { RoleTypes } from '@/portainer/rbac/models/role';

class KubernetesResourcePoolAccessController {
  /* @ngInject */
  constructor($async, $http, $state, Notifications, KubernetesResourcePoolService, RoleService, GroupService, AccessService, EndpointService) {
    Object.assign(this, { $async, $http, $state, Notifications, KubernetesResourcePoolService, RoleService, GroupService, AccessService, EndpointService });
    this.unauthorizeAccess = this.unauthorizeAccess.bind(this);
    this.updateAction = this.updateAction.bind(this);
  }

  $onInit() {
    this.state = { actionInProgress: false, viewReady: false };
    this.formValues = { multiselectOutput: [], roleId: RoleTypes.READ_ONLY };
    return this.$async(async () => {
      try {
        const name = this.$transition$.params().id;
        this.url = 'api/kubernetes/' + this.endpoint.Id + '/namespaces/' + encodeURIComponent(name) + '/access';
        const [endpoint, pool, { data }, roles] = await Promise.all([
          this.EndpointService.endpoint(this.endpoint.Id),
          this.KubernetesResourcePoolService.get(name),
          this.$http.get(this.url),
          this.RoleService.roles(),
        ]);
        const group = await this.GroupService.group(endpoint.GroupId);
        const accesses = await this.AccessService.accesses(endpoint, group, roles);
        this.pool = pool;
        this.roles = [{ Id: 0, Name: 'Inherit environment role' }, ...roles.filter((r) => r.Id !== RoleTypes.ENDPOINT_ADMIN && r.Id !== RoleTypes.STANDARD)];
        this.policy = { UserAccessPolicies: data.UserAccessPolicies || {}, TeamAccessPolicies: data.TeamAccessPolicies || {} };
        this.authorizedUsersAndTeams = [];
        this.availableUsersAndTeams = [];
        for (const item of accesses.authorizedUsersAndTeams) {
          const policy = this.policies(this.policy, item)[item.Id];
          item.Inherited = false;
          item.Override = false;
          if (policy) {
            const id = policy.RoleId === RoleTypes.STANDARD ? 0 : policy.RoleId || 0;
            item.Role = this.roles.find((r) => r.Id === id) || { Id: id, Name: 'Invalid role' };
            this.authorizedUsersAndTeams.push(item);
          } else {
            this.availableUsersAndTeams.push(item);
          }
        }
      } catch (err) {
        this.Notifications.error('Failure', err, 'Unable to retrieve namespace access');
      } finally {
        this.state.viewReady = true;
      }
    });
  }

  policies(policy, item) {
    return item.Type === 'user' ? policy.UserAccessPolicies : policy.TeamAccessPolicies;
  }

  authorizeAccess() {
    const policy = angular.copy(this.policy);
    for (const item of this.formValues.multiselectOutput) {
      this.policies(policy, item)[item.Id] = { RoleId: this.formValues.roleId };
    }
    return this.save(policy);
  }

  updateAction() {
    const policy = angular.copy(this.policy);
    for (const item of this.authorizedUsersAndTeams.filter((entry) => entry.Updated)) {
      this.policies(policy, item)[item.Id] = { RoleId: item.Role.Id };
    }
    return this.save(policy);
  }

  unauthorizeAccess(items) {
    const policy = angular.copy(this.policy);
    for (const item of items) {
      delete this.policies(policy, item)[item.Id];
    }
    return this.save(policy);
  }

  save(policy) {
    if (this.state.actionInProgress) return;
    this.state.actionInProgress = true;
    return this.$async(async () => {
      try {
        await this.$http.put(this.url, policy);
        this.Notifications.success('Namespace access updated');
        this.$state.reload(this.$state.current);
      } catch (err) {
        this.Notifications.error('Failure', err, 'Unable to save namespace access');
      } finally {
        this.state.actionInProgress = false;
      }
    });
  }
}

export default KubernetesResourcePoolAccessController;
angular.module('portainer.kubernetes').controller('KubernetesResourcePoolAccessController', KubernetesResourcePoolAccessController);
