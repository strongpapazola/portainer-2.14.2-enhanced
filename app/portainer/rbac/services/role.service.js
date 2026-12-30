/* @ngInject */
export function RoleService(Roles) {
  return {
    roles: () => Roles.query().$promise,
  };
}
