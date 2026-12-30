import _ from 'lodash-es';

export default class RolesController {
  /* @ngInject */
  constructor(Notifications, RoleService, $async, $state) {
    Object.assign(this, { Notifications, RoleService, $async, $state });
    this.groups = [
      {
        name: 'Kubernetes',
        actions: [
          ['KubernetesPodLogs', 'Read pod logs'],
          ['KubernetesWorkloadScale', 'Scale deployments, stateful sets and replica sets'],
          ['KubernetesWorkloadCreate', 'Create workload controllers'],
          ['KubernetesWorkloadEdit', 'Edit workload controllers'],
          ['KubernetesWorkloadDelete', 'Delete workload controllers'],
          ['KubernetesWorkloadRestart', 'Restart managed pods with Redeploy'],
          ['KubernetesPodExec', 'Run commands in pods using the console'],
        ],
      },
      {
        name: 'Docker',
        actions: [
          ['DockerContainerStart', 'Start containers'],
          ['DockerContainerStop', 'Stop containers'],
          ['DockerContainerRestart', 'Restart containers'],
          ['DockerContainerPause', 'Pause containers'],
          ['DockerContainerUnpause', 'Resume containers'],
          ['DockerContainerLogs', 'Read container logs'],
          ['DockerServiceLogs', 'Read service logs'],
          ['DockerTaskLogs', 'Read task logs'],
        ],
      },
    ];
    this.edit = this.edit.bind(this);
  }

  $onInit() {
    return this.$async(async () => {
      try {
        this.roles = _.orderBy(await this.RoleService.roles(), ['Priority', 'Name']);
      } catch (err) {
        this.Notifications.error('Failure', err, 'Unable to retrieve roles');
      }
    });
  }

  edit(role = {}) {
    this.confirmDelete = false;
    this.draft = { id: role.Id, name: role.Name || '', description: role.Description || '', actions: {} };
    for (const action of role.Actions || []) {
      this.draft.actions[action] = true;
    }
  }

  submit(remove = false) {
    if (this.busy) return;
    const { id, name, description, actions } = this.draft;
    this.busy = true;
    return this.$async(async () => {
      try {
        if (remove) {
          await this.RoleService.remove(id);
        } else {
          await this.RoleService.save(id, { Name: name.trim(), Description: description.trim(), Actions: Object.keys(actions).filter((key) => actions[key]) });
        }
        this.Notifications.success(remove ? 'Role deleted' : 'Role saved');
        this.$state.reload();
      } catch (err) {
        this.Notifications.error('Failure', err, remove ? 'Unable to delete role' : 'Unable to save role');
      } finally {
        this.busy = false;
      }
    });
  }
}
