import angular from 'angular';
import { updateNamespaces } from 'Kubernetes/store/namespace';
import { PortainerEndpointTypes } from 'Portainer/models/endpoint/models';

class KubernetesDashboardController {
  /* @ngInject */
  constructor($async, $http, API_ENDPOINT_ENDPOINTS, Notifications) {
    this.$async = $async;
    this.$http = $http;
    this.apiUrl = API_ENDPOINT_ENDPOINTS;
    this.Notifications = Notifications;
  }

  $onInit() {
    return this.$async(async () => {
      this.state = { viewReady: false };
      this.showEnvUrl = this.endpoint.Type !== PortainerEndpointTypes.EdgeAgentOnKubernetesEnvironment;

      try {
        const { data } = await this.$http.get(`${this.apiUrl}/${this.endpoint.Id}/kubernetes/portainer/dashboard`);
        updateNamespaces(data.namespaceList);
        this.summary = data;
        this.endpointTags = data.tags.join(', ') || '-';
      } catch (err) {
        this.Notifications.error('Failure', err, 'Unable to load dashboard data');
      } finally {
        this.state.viewReady = true;
      }
    });
  }
}

export default KubernetesDashboardController;
angular.module('portainer.kubernetes').controller('KubernetesDashboardController', KubernetesDashboardController);
