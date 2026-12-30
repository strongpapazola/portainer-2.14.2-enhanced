import RolesController from './roles.controller';

const actions = ['KubernetesWorkloadCreate', 'KubernetesWorkloadEdit', 'KubernetesWorkloadDelete', 'KubernetesWorkloadRestart', 'KubernetesPodExec'];

function form() {
  const roleService = { save: jest.fn() };
  const ctrl = new RolesController({ success: jest.fn() }, roleService, (fn) => fn(), { reload: jest.fn() });
  return { ctrl, save: roleService.save };
}

test('offers all five actions separately with no default grants', async () => {
  const { ctrl, save } = form();
  const kubernetes = ctrl.groups.find((group) => group.name === 'Kubernetes');
  expect(kubernetes.actions.map(([action]) => action)).toEqual(['KubernetesPodLogs', 'KubernetesWorkloadScale', ...actions]);
  ctrl.edit();
  ctrl.draft.name = 'Viewer';
  await ctrl.submit();
  expect(save).toHaveBeenCalledWith(undefined, { Name: 'Viewer', Description: '', Actions: [] });
});

test.each(actions)('can grant and revoke %s while preserving other actions', async (action) => {
  const { ctrl, save } = form();
  const role = { Id: 1001, Name: 'Operator', Description: 'Scoped', Actions: ['KubernetesPodLogs', 'DockerTaskLogs'] };
  ctrl.edit(role);
  ctrl.draft.actions[action] = true;
  await ctrl.submit();
  const payload = { Name: role.Name, Description: role.Description, Actions: [...role.Actions, action] };
  expect(save).toHaveBeenCalledWith(role.Id, payload);
  ctrl.edit({ ...payload, Id: role.Id });
  expect(ctrl.draft.actions[action]).toBe(true);
  ctrl.draft.actions[action] = false;
  await ctrl.submit();
  expect(save).toHaveBeenLastCalledWith(role.Id, { ...payload, Actions: role.Actions });
});
