import angular from 'angular';
import { Edition } from '@/portainer/feature-flags/enums';
import { init } from '@/portainer/feature-flags/feature-flags.service';
import Converter from 'Kubernetes/converters/resourceQuota';
import CreateController from './create/createResourcePoolController';

// Register the module before loading Angular services and controllers.
angular.module('portainer.kubernetes', []);
const { KubernetesResourcePoolService } = require('Kubernetes/services/resourcePoolService');
const EditController = require('./edit/resourcePoolController').default;

const fast = 'fast.ssd.storageclass.storage.k8s.io/requests.storage';
const lb = 'services.loadbalancers';
const endpoint = { Id: 2, Kubernetes: { Configuration: { StorageClasses: [{ Name: 'fast.ssd' }, { Name: 'slow' }], IngressClasses: [] } } };
const run = (fn, ...args) => fn(...args);
const auth = (admin) => ({ isAdmin: () => admin });
const nodeService = { get: async () => [{ CPU: 4, Memory: '8Gi' }] };
const endpointService = { registries: async () => [] };
const notifications = {
  error: (message, error) => {
    throw error;
  },
};

function formFixture(hard) {
  const quota = Converter.apiToResourceQuota({ metadata: { namespace: 'team', name: 'portainer-rq-team' }, spec: { hard } });
  const form = Converter.quotaToResourcePoolFormValues(quota, endpoint.Kubernetes.Configuration.StorageClasses);
  form.EndpointId = endpoint.Id;
  return form;
}

function service(admin) {
  const namespaces = { create: jest.fn() };
  const quotas = { patch: jest.fn(), create: jest.fn(), delete: jest.fn() };
  const pools = KubernetesResourcePoolService(run, endpointService, namespaces, quotas, {}, {}, auth(admin));
  return { namespaces, quotas, pools };
}

test('rejects invalid limits before creating the namespace', async () => {
  const { pools, namespaces } = service(true);
  const values = formFixture({ [lb]: '1' });
  values.LoadBalancersLimit = -1;
  await expect(pools.create(values)).rejects.toThrow();
  expect(namespaces.create).not.toHaveBeenCalled();
});

test('propagates a denied quota update without retrying as a create or delete', async () => {
  const { pools, quotas } = service(true);
  const old = formFixture({ [lb]: '1' });
  quotas.patch.mockRejectedValueOnce(new Error('Forbidden'));
  await expect(pools.patch(old, { ...old, LoadBalancersLimit: 2 })).rejects.toThrow('Forbidden');
  expect(quotas.create).not.toHaveBeenCalled();
  expect(quotas.delete).not.toHaveBeenCalled();
  expect(old.LoadBalancersLimit).toBe(1);
});

test('denies non-admin namespace and quota writes', async () => {
  const { pools, namespaces, quotas } = service(false);
  const values = formFixture({ [lb]: '1' });
  await expect(pools.create(values)).rejects.toThrow();
  await expect(pools.patch(values, formFixture({ [lb]: '2' }))).rejects.toThrow();
  expect(namespaces.create).not.toHaveBeenCalled();
  expect(quotas.patch).not.toHaveBeenCalled();
});

test.each([{ Name: 'another' }, { EndpointId: 3 }, { Name: '../team' }])('refuses to move a quota on edit (%p)', async (changes) => {
  const { pools, quotas } = service(true);
  const old = formFixture({ [lb]: '1' });
  await expect(pools.patch(old, { ...old, ...changes, LoadBalancersLimit: 2 })).rejects.toThrow();
  expect(quotas.patch).not.toHaveBeenCalled();
});

test.each([{ Name: 'default' }, { Name: '../team' }, { IsSystem: true }])('rejects quota changes in protected or invalid namespaces (%p)', async (changes) => {
  const { pools, quotas } = service(true);
  const old = { ...formFixture({ [lb]: '1' }), ...changes };
  await expect(pools.patch(old, { ...old, LoadBalancersLimit: 2 })).rejects.toThrow();
  expect(quotas.patch).not.toHaveBeenCalled();
});

test('patches a shared quota, deletes a final managed quota, and creates a new standalone quota', async () => {
  const { pools, quotas } = service(true);
  const shared = formFixture({ [fast]: '1Gi', pods: '5' });
  const updated = angular.copy(shared);
  updated.StorageClasses[0].Selected = false;
  await pools.patch(shared, updated);
  expect(quotas.patch).toHaveBeenCalledWith(expect.objectContaining({ Namespace: 'team' }), expect.objectContaining({ Hard: { pods: '5' } }));
  expect(quotas.delete).not.toHaveBeenCalled();
  const last = formFixture({ [lb]: '0' });
  const unset = { ...last, UseLoadBalancersQuota: false };
  await pools.patch(last, unset);
  expect(quotas.delete).toHaveBeenCalledWith(expect.objectContaining({ Namespace: 'team', Name: 'portainer-rq-team' }));
  await pools.patch(unset, last);
  expect(quotas.create).toHaveBeenCalledWith(expect.objectContaining({ Hard: { [lb]: '0' } }));
});

test('create form uses configured classes and accepts a standalone zero quota', async () => {
  const ctrl = new CreateController(run, {}, {}, notifications, nodeService, { get: async () => [] }, {}, auth(true), endpointService);
  ctrl.endpoint = endpoint;
  await ctrl.$onInit();
  expect(ctrl.formValues.StorageClasses.map((row) => row.Name)).toEqual(['fast.ssd', 'slow']);
  expect(ctrl.isCreateButtonDisabled()).toBe(true);
  ctrl.formValues.UseLoadBalancersQuota = true;
  ctrl.formValues.LoadBalancersLimit = 0;
  expect(ctrl.isCreateButtonDisabled()).toBe(false);
  ctrl.formValues.HasQuota = false;
  ctrl.formValues.LoadBalancersLimit = 1.5;
  expect(ctrl.isCreateButtonDisabled()).toBe(true);
});

test('edit checks standalone fields and warns on reductions, including zero and unit changes', () => {
  const ctrl = new EditController();
  ctrl.state = { duplicates: { ingressHosts: {} } };
  ctrl.isAdmin = ctrl.isEditable = true;
  ctrl.savedFormValues = formFixture({ [fast]: '1Gi', [lb]: '2' });
  ctrl.formValues = angular.copy(ctrl.savedFormValues);
  expect(ctrl.hasResourceQuotaBeenReduced()).toBe(false);
  ctrl.formValues.LoadBalancersLimit = 0;
  expect(ctrl.hasResourceQuotaBeenReduced()).toBe(true);
  ctrl.formValues.UseLoadBalancersQuota = false;
  ctrl.formValues.StorageClasses[0].SizeUnit = 'Mi';
  expect(ctrl.hasResourceQuotaBeenReduced()).toBe(true);
  ctrl.formValues.StorageClasses[0].Size = undefined;
  expect(ctrl.isUpdateButtonDisabled()).toBe(true);
});

function render(edit, isAdmin, isEditable) {
  const read = (file) => jest.requireActual('fs').readFileSync(`${__dirname}/${file}`, 'utf8');
  const injector = angular.injector(['ng', 'portainer.kubernetes']);
  const scope = injector.get('$rootScope').$new();
  const ctrl = {
    state: { viewReady: true, isAdmin },
    isAdmin,
    isEditable,
    formValues: formFixture({ [fast]: '2Gi', [lb]: '0' }),
    isCreateButtonDisabled: () => false,
    isUpdateButtonDisabled: () => false,
    hasEventWarnings: () => false,
  };
  scope[edit ? 'ctrl' : '$ctrl'] = ctrl;
  const cache = injector.get('$templateCache');
  cache.put('./namespace-quotas.html', read('components/namespace-quotas/namespace-quotas.html'));
  cache.put('./storage-class-switch.html', read('components/storage-class-switch/storage-class-switch.html'));
  const view = read(edit ? 'edit/resourcePool.html' : 'create/createResourcePool.html');
  const element = injector.get('$compile')('<div>' + view + '</div>')(scope);
  scope.$digest();
  return { root: element[0], scope, ctrl };
}

describe('namespace forms', () => {
  beforeAll(async () => {
    require('./components/namespace-quotas');
    require('./components/storage-class-switch');
    await init(Edition.BE);
  });

  test.each([true, false])('edit=%s renders an input per enabled quota and validates fractions', (edit) => {
    const { root, ctrl } = render(edit, true, true);
    const lbInput = root.querySelector('input[name="load_balancers_limit"]');
    expect(lbInput.value).toBe('0');
    expect(root.querySelectorAll('storage-class-switch')).toHaveLength(2);
    const size = root.querySelector('input[name="storage_limit_0"]');
    expect(size.value).toBe('2');
    expect(root.querySelector('input[name="storage_limit_1"]')).toBeNull();
    angular.element(size).val('1.5').triggerHandler('input');
    expect(ctrl.formValues.StorageClasses[0].Size).toBeUndefined();
    expect(root.querySelector('form').classList.contains('ng-invalid-step')).toBe(true);
  });

  test.each([
    [true, false, true],
    [true, true, false],
    [false, false, true],
  ])('edit=%s, admin=%s, editable=%s hides quota controls', (edit, admin, editable) => {
    const { root } = render(edit, admin, editable);
    expect(root.querySelector('por-switch-field, storage-class-switch, input[name="load_balancers_limit"]')).toBeNull();
  });
});
