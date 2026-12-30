/* @ngInject */
export function RoleService(Roles) {
  return {
    roles: () => Roles.query().$promise,
    save: (id, payload) => (id ? Roles.update({ id }, payload) : Roles.create(payload)).$promise,
    remove: (id) => Roles.remove({ id }).$promise,
  };
}
