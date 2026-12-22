import { KubernetesConfigurationTypes } from 'Kubernetes/models/configuration/models';
import KubernetesSecretConverter from 'Kubernetes/converters/secret';

export default class {
  /* @ngInject */
  constructor($async, $http, API_ENDPOINT_ENDPOINTS, EndpointProvider, Notifications) {
    this.$async = $async;
    this.$http = $http;
    this.apiUrl = API_ENDPOINT_ENDPOINTS;
    this.EndpointProvider = EndpointProvider;
    this.Notifications = Notifications;
  }

  $onInit() {
    this.state = { loading: true, secrets: [] };
    return this.$async(async () => {
      try {
        const endpointId = this.EndpointProvider.endpointID();
        const configurations = this.configurations.filter((config) => config.Type === KubernetesConfigurationTypes.SECRET);
        const secrets = await Promise.all(
          configurations.map(async ({ Name, Namespace }) => {
            const path = `${this.apiUrl}/${endpointId}/kubernetes/api/v1/namespaces/${encodeURIComponent(Namespace)}/secrets/${encodeURIComponent(Name)}`;
            const { data } = await this.$http.get(path);
            return KubernetesSecretConverter.apiToSecret(data).Data;
          })
        );
        this.state.secrets = secrets.flat().map(({ Key, Value }) => ({ key: Key, value: Value }));
      } catch (err) {
        this.Notifications.error('Failure', err, 'Unable to retrieve application secrets');
      } finally {
        this.state.loading = false;
      }
    });
  }
}
