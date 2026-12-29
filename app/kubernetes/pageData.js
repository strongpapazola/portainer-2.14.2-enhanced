import { safeDump } from 'js-yaml';
import { get as getLocalStorage } from '@/portainer/hooks/useLocalStorage';
import { updateNamespaces } from './store/namespace';

const requests = new WeakMap();
let pageUser;
let snapshot;
let expiry;

export function isKubernetesPage(name) {
  return (name && name.startsWith('kubernetes.')) || name === 'portainer.k8sendpoint.kubernetesConfig';
}

export function pageRequest(transition, apiUrl) {
  const view = transition.to().name;
  const { endpointId, namespace, name, pod, container, id, templateId } = transition.params();
  const configure = view === 'portainer.k8sendpoint.kubernetesConfig';
  const base = `${apiUrl}/${Number(configure ? id : endpointId)}/kubernetes/portainer`;
  if (view === 'kubernetes.dashboard' || view === 'kubernetes.applications') {
    return { url: `${base}/${view.split('.')[1]}`, params: { context: 1 } };
  }
  // Never send free-form route state (e.g. template fileContent) in a query.
  return { url: `${base}/page`, params: { view, namespace, name, pod, container, id: configure ? undefined : id, templateId } };
}

export function loadPage(transition, $http, apiUrl) {
  if (!requests.has(transition)) {
    const { url, params } = pageRequest(transition, apiUrl);
    const jwt = getLocalStorage('JWT', '');
    const request = $http.get(url, { params }).then(({ data }) => {
      if (!jwt || jwt !== getLocalStorage('JWT', '')) {
        throw new Error('Session changed while loading Kubernetes data');
      }
      return data;
    });
    requests.set(transition, request);
  }
  return requests.get(transition);
}

export function getPageUser(endpointId, jwt) {
  if (pageUser && pageUser.jwt === jwt && pageUser.endpointId === Number(endpointId)) {
    return pageUser.user;
  }
}

function endInitialReads() {
  clearTimeout(expiry);
  snapshot = undefined;
}

export function clearPage() {
  endInitialReads();
  pageUser = undefined;
}

// Only the winning transition may publish its data. Subsequent refreshes,
// mutations and interactive reads go through the normal API clients.
export function activatePage(data, jwt) {
  clearPage();
  if (!jwt || jwt !== getLocalStorage('JWT', '')) {
    return;
  }
  const { endpoint, user } = data.context;
  pageUser = { endpointId: endpoint.Id, user, jwt };
  if (data.namespaceList) {
    updateNamespaces(data.namespaceList);
  }
  if (data.resources) {
    const key = `endpoints/${endpoint.Id}/kubernetes/portainer/applications`;
    data.responses = { [key]: { status: 200, body: { namespaces: data.namespaces, resources: data.resources } } };
  }
  if (data.responses) {
    snapshot = data.responses;
    delete data.responses;
    expiry = setTimeout(endInitialReads, 5000);
  }
}

// The application detail view asks for the bound service and scaler after
// matching them in their lists. Reuse that exact authorized list revision.
function listedObject(key) {
  const match = key.match(/^(.+\/(services|horizontalpodautoscalers))\/([^/?]+)$/);
  if (!match) {
    return;
  }
  const [, list, resource, name] = match;
  const entry = snapshot[list];
  const item = entry && entry.status === 200 && entry.body.items.find((obj) => obj.metadata.name === name);
  if (item) {
    const service = resource === 'services';
    return { status: 200, body: { apiVersion: service ? 'v1' : 'autoscaling/v1', kind: service ? 'Service' : 'HorizontalPodAutoscaler', ...item } };
  }
}

export function readPageResponse(method, url, accept) {
  if (!snapshot) {
    return;
  }
  if (method.toUpperCase() !== 'GET' || pageUser.jwt !== getLocalStorage('JWT', '')) {
    endInitialReads();
    return;
  }
  const target = new URL(url, document.baseURI);
  const api = new URL('api/', document.baseURI);
  if (target.origin !== api.origin || !target.pathname.startsWith(api.pathname)) {
    return;
  }
  target.searchParams.sort();
  const key = target.pathname.slice(api.pathname.length) + target.search;
  const entry = Object.prototype.hasOwnProperty.call(snapshot, key) ? snapshot[key] : listedObject(key);
  if (!entry) {
    return;
  }
  const { status, body, text } = entry;
  if (status === 200 && accept === 'application/yaml') {
    return { status, value: safeDump(body, { noRefs: true }), type: 'application/yaml' };
  }
  return text !== undefined ? { status, value: text, type: 'text/plain' } : { status, value: JSON.stringify(body), type: 'application/json' };
}

// Preserve $resource's normal response transforms, including logs, YAML,
// error handling and an independent object graph for each consumer.
export function pageHttpBackend(delegate, rootScope) {
  return function (method, url, body, callback, headers, ...args) {
    const hit = readPageResponse(method, url, headers && headers.Accept);
    if (!hit) {
      return delegate(method, url, body, callback, headers, ...args);
    }
    rootScope.$evalAsync(() => callback(hit.status, hit.value, `Content-Type: ${hit.type}`, hit.status === 200 ? 'OK' : 'Error', 'complete'));
  };
}

/* @ngInject */
export function registerPageLoads($transitions, $http, API_ENDPOINT_ENDPOINTS, Authentication, $state, Notifications) {
  for (const event of ['pointerdown', 'keydown', 'submit']) {
    document.addEventListener(event, endInitialReads, true);
  }
  $transitions.onStart({}, (transition) => {
    endInitialReads();
    if (!isKubernetesPage(transition.to().name)) {
      transition.onSuccess({}, clearPage);
      return;
    }
    if (!Authentication.isAuthenticated()) {
      return $state.target('portainer.logout');
    }
    const jwt = getLocalStorage('JWT', '');
    return loadPage(transition, $http, API_ENDPOINT_ENDPOINTS).then(
      (data) => {
        transition.onSuccess(
          {},
          () => {
            requests.delete(transition);
            activatePage(data, jwt);
          },
          { priority: 10000 }
        );
      },
      (err) => {
        if (err.status === 401) {
          return $state.target('portainer.logout', { error: 'Your session has expired' });
        }
        Notifications.error('Failed loading Kubernetes page', err);
        return $state.target('portainer.home');
      }
    );
  });
}
