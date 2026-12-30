import angular from 'angular';
import controller from './audit.controller';

export default angular
  .module('portainer.app.user-activity', [])
  .component('auditView', {
    templateUrl: './audit.html',
    controller,
  })
  .config(config).name;

/* @ngInject */
function config($stateRegistryProvider) {
  for (const type of ['auth', 'activity']) {
    $stateRegistryProvider.register({
      name: 'portainer.' + type + 'Logs',
      url: '/' + type + '-logs',
      views: { 'content@': { component: 'auditView' } },
    });
  }
}
