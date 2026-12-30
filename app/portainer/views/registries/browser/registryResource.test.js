import angular from 'angular';
import 'angular-resource';
import 'angular-mocks';

angular
  .module('portainer.app', ['ngResource'])
  .constant('API_ENDPOINT_REGISTRIES', 'api/registries')
  .value('$async', (fn) => fn())
  .value('EndpointService', {})
  .value('ImageHelper', {})
  .value('FileUploadService', {});

require('../../../rest/registry');
require('../../../services/api/registryService');

it('sends paging, nested repositories and confirmed digest deletion to the separate registry routes', () => {
  const injector = angular.injector(['ng', 'ngMock', 'portainer.app']);
  const http = injector.get('$httpBackend');
  const service = injector.get('RegistryService');
  const digest = 'sha256:' + 'a'.repeat(64);

  http.expectGET('api/registries/7/repositories?last=&limit=25').respond({ items: ['team/app'], next: '' });
  http.expectGET('api/registries/7/tags?last=v1&limit=25&repository=team%2Fapp').respond({ items: ['v2'], next: '' });
  http.expectGET('api/registries/7/manifest?repository=team%2Fapp&tag=v2').respond({ digest, canDelete: true });
  http.expectDELETE('api/registries/7/manifest?confirm=true&digest=' + digest + '&repository=team%2Fapp&tag=v2').respond(204);

  const page = service.repositories(7, { limit: 25, last: '' });
  service.tags(7, 'team/app', { limit: 25, last: 'v1' });
  service.manifest(7, 'team/app', 'v2');
  service.deleteManifest(7, 'team/app', 'v2', digest);
  let items;
  page.then((result) => {
    items = result.items;
  });
  http.flush();
  http.verifyNoOutstandingExpectation();
  expect(items).toEqual(['team/app']);
});
