import angular from 'angular';
import { updateNamespaces } from 'Kubernetes/store/namespace';
import { PortainerEndpointTypes } from 'Portainer/models/endpoint/models';

class KubernetesDashboardController {
  $onInit() {
    this.showEnvUrl = this.endpoint.Type !== PortainerEndpointTypes.EdgeAgentOnKubernetesEnvironment;
    updateNamespaces(this.dashboardData.namespaceList);
    this.summary = this.dashboardData;
    this.endpointTags = this.dashboardData.tags.join(', ') || '-';
    this.state = { viewReady: true };
  }
}

export default KubernetesDashboardController;
angular.module('portainer.kubernetes').controller('KubernetesDashboardController', KubernetesDashboardController);
