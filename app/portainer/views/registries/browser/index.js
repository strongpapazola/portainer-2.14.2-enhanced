import angular from 'angular';
import controller from './registryBrowserController';

angular.module('portainer.app').component('registryBrowser', {
  templateUrl: './registryBrowser.html',
  controller,
});
