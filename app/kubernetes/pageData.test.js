import { activatePage, clearPage, getPageUser, loadPage, pageHttpBackend, pageRequest, readPageResponse } from './pageData';

const endpointPath = 'endpoints/29/kubernetes';
const services = `${endpointPath}/api/v1/namespaces/default/services`;
const jwt = 'fixture';
const context = { endpoint: { Id: 29 }, user: { Id: 7 } };

function transition(view, params = {}) {
  return { to: () => ({ name: view }), params: () => ({ endpointId: 29, ...params }) };
}

beforeEach(() => {
  localStorage.setItem('portainer.JWT', JSON.stringify(jwt));
  activatePage(
    {
      context,
      responses: {
        [services]: { status: 200, body: { items: [{ metadata: { name: 'web' } }] } },
        'custom_templates?type=3': { status: 403, body: { message: 'Denied' } },
        users: { status: 200, body: [] },
      },
    },
    jwt
  );
});

afterEach(() => {
  clearPage();
  localStorage.removeItem('portainer.JWT');
});

test('root, endpoint and view share one in-flight request per transition', async () => {
  const http = { get: jest.fn().mockResolvedValue({ data: { context } }) };
  const page = transition('kubernetes.cluster');
  await Promise.all([loadPage(page, http, 'api/endpoints'), loadPage(page, http, 'api/endpoints'), loadPage(page, http, 'api/endpoints')]);
  expect(http.get).toHaveBeenCalledTimes(1);
  expect(http.get).toHaveBeenCalledWith(`api/${endpointPath}/portainer/page`, { params: expect.objectContaining({ view: 'kubernetes.cluster' }) });
  await loadPage(transition('kubernetes.cluster'), http, 'api/endpoints');
  expect(http.get).toHaveBeenCalledTimes(2);
});

test('does not send template contents in the page request', () => {
  const page = transition('kubernetes.templates.custom.new', { fileContent: 'private' });
  expect(pageRequest(page, 'api/endpoints').params).not.toHaveProperty('fileContent');
});

test('serves bound services as YAML and preserves error status without a network read', () => {
  const delegate = jest.fn();
  const backend = pageHttpBackend(delegate, { $evalAsync: (fn) => fn() });
  const done = jest.fn();
  backend('GET', `api/${services}/web`, null, done, { Accept: 'application/yaml' });
  expect(done.mock.calls[0][1]).toContain('kind: Service');
  backend('GET', 'api/custom_templates?type=3', null, done, {});
  expect(done.mock.calls[1][0]).toBe(403);
  expect(delegate).not.toHaveBeenCalled();
});

test('does not reuse reads across sessions, environments, origins or query parameters', () => {
  expect(getPageUser(29, jwt)).toEqual(context.user);
  expect(getPageUser(30, jwt)).toBeUndefined();
  expect(readPageResponse('GET', 'https://other.invalid/api/users')).toBeUndefined();
  expect(readPageResponse('GET', 'api/custom_templates?type=2')).toBeUndefined();
  expect(readPageResponse('GET', `api/${services.replace('29', '30')}`)).toBeUndefined();
  localStorage.setItem('portainer.JWT', JSON.stringify('changed'));
  expect(readPageResponse('GET', 'api/users')).toBeUndefined();
});

test('a write invalidates initial reads and passes through to the API', () => {
  const delegate = jest.fn();
  const backend = pageHttpBackend(delegate, {});
  backend('PUT', 'api/users/7', {}, jest.fn(), {});
  backend('GET', 'api/users', null, jest.fn(), {});
  expect(delegate).toHaveBeenCalledTimes(2);
});
