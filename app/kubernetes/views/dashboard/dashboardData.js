import { get as getLocalStorage } from '@/portainer/hooks/useLocalStorage';

const dashboardRequests = new WeakMap();
let dashboardUser;

export function isDashboardTransition(transition) {
  return transition.to().name === 'kubernetes.dashboard';
}

export function loadDashboard(transition, $http, apiUrl) {
  if (!dashboardRequests.has(transition)) {
    const endpointId = Number(transition.params().endpointId);
    const jwt = getLocalStorage('JWT', '');
    const request = $http.get(`${apiUrl}/${endpointId}/kubernetes/portainer/dashboard`, { params: { context: 1 } }).then(({ data }) => {
      if (jwt === getLocalStorage('JWT', '')) {
        dashboardUser = { endpointId, jwt, user: data.context.user };
      }
      return data;
    });
    dashboardRequests.set(transition, request);
  }
  return dashboardRequests.get(transition);
}

export function getDashboardUser(endpointId, jwt) {
  if (dashboardUser && dashboardUser.jwt === jwt && dashboardUser.endpointId === Number(endpointId)) {
    return dashboardUser.user;
  }
  return undefined;
}

export function clearDashboardUser() {
  dashboardUser = undefined;
}
