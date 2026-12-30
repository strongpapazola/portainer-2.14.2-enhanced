angular.module('portainer.app').component('accessDatatable', {
  templateUrl: './accessDatatable.html',
  controller: 'AccessDatatableController',
  bindings: {
    titleText: '@',
    titleIcon: '@',
    dataset: '<',
    roles: '<',
    showRoles: '<',
    tableKey: '@',
    orderBy: '@',
    removeAction: '<',
    updateAction: '<',
    reverseOrder: '<',
    inheritFrom: '<',
  },
});
