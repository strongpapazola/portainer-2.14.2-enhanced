import { applyPatch } from 'fast-json-patch';
import { KubernetesResourcePoolFormValues } from 'Kubernetes/models/resource-pool/formValues';
import { KubernetesResourceQuotaDefaults } from 'Kubernetes/models/resource-quota/models';
import Converter from './resourceQuota';

const fast = 'fast.ssd.storageclass.storage.k8s.io/requests.storage';
const slow = 'slow.storageclass.storage.k8s.io/requests.storage';
const lb = 'services.loadbalancers';
const classes = [{ Name: 'fast.ssd' }, { Name: 'slow' }];

function form(values) {
  return Object.assign(new KubernetesResourcePoolFormValues(KubernetesResourceQuotaDefaults), { Name: 'team' }, values);
}

function read(hard) {
  const quota = Converter.apiToResourceQuota({ metadata: { namespace: 'team', name: 'portainer-rq-team' }, spec: { hard } });
  return Converter.quotaToResourcePoolFormValues(quota, classes);
}

const convert = Converter.resourcePoolFormValuesToResourceQuota;

test('creates independent storage and LoadBalancer quotas, including explicit zero', () => {
  const quota = convert(
    form({
      UseLoadBalancersQuota: true,
      LoadBalancersLimit: 0,
      StorageClasses: [
        { Name: 'fast.ssd', Selected: true, Size: 7, SizeUnit: 'Gi' },
        { Name: 'slow', Selected: true, Size: 0, SizeUnit: 'Mi' },
      ],
    })
  );
  expect(Converter.createPayload(quota)).toMatchObject({
    metadata: { name: 'portainer-rq-team', namespace: 'team' },
    spec: { hard: { [fast]: '7Gi', [slow]: '0', [lb]: '0' } },
  });
  expect(Object.keys(Converter.createPayload(quota).spec.hard)).toHaveLength(3);
});

test('keeps CPU and memory requests and limits for legacy forms and ignores disabled fields', () => {
  const values = form({
    HasQuota: true,
    CpuLimit: 0.5,
    MemoryLimit: 128,
    LoadBalancersLimit: -1,
    StorageClasses: [{ Name: 'slow', Selected: false, Size: -1 }],
  });
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual({ 'requests.cpu': 0.5, 'limits.cpu': 0.5, 'requests.memory': 128000000, 'limits.memory': 128000000 });
  values.HasQuota = false;
  expect(convert(values)).toBeUndefined();
  expect(convert({ Name: 'team', HasQuota: false })).toBeUndefined();
});

test('round-trips an existing quota without rewriting units, missing requests, zeroes, or unrelated limits', () => {
  const hard = { 'limits.cpu': '300m', 'limits.memory': '128Mi', 'requests.memory': '50M', pods: '16', [fast]: '50Mi', [slow]: '0', [lb]: '0' };
  const values = read(hard);
  expect(values.StorageClasses).toEqual([
    expect.objectContaining({ Name: 'fast.ssd', Selected: true, Size: 50, SizeUnit: 'Mi' }),
    expect.objectContaining({ Name: 'slow', Selected: true, Size: 0 }),
  ]);
  expect(values.UseLoadBalancersQuota).toBe(true);
  expect(values.LoadBalancersLimit).toBe(0);
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual(hard);
});

test('edits and removes only selected limits with escaped JSON Patch paths', () => {
  const hard = { 'requests.storage': '1T', 'limits.memory': '128Mi', 'requests.memory': '30M', pods: '8', [fast]: '7Gi', [lb]: '2' };
  const values = read(hard);
  const before = convert(values);
  values.StorageClasses[0].Selected = false;
  Object.assign(values.StorageClasses[1], { Selected: true, Size: 20, SizeUnit: 'G' });
  values.LoadBalancersLimit = 0;
  const patch = Converter.patchPayload(before, convert(values));
  const result = applyPatch({ spec: { hard: { ...hard } } }, patch, true).newDocument;
  expect(result.spec.hard).toEqual({ 'requests.storage': '1T', 'limits.memory': '128Mi', 'requests.memory': '30M', pods: '8', [slow]: '20G', [lb]: '0' });
  expect(patch).toHaveLength(3);
});

test('preserves canonical counts, classes missing from configuration, and quantities beyond the editor range', () => {
  const archived = 'archived.storageclass.storage.k8s.io/requests.storage';
  const hard = { [lb]: '1k', [fast]: '3e9', [archived]: '1024Mi', [slow]: '0Gi' };
  const values = read(hard);
  expect(values.LoadBalancersLimit).toBe(1000);
  expect(values.StorageClasses).toContainEqual(expect.objectContaining({ Name: 'archived', Size: 1024, SizeUnit: 'Mi', Selected: true }));
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual(hard);
  values.LoadBalancersLimit = 12;
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual({ ...hard, [lb]: '12' });
});

test('preserves a load balancer count outside the editor range while updating storage', () => {
  const values = read({ [lb]: '9007199254740993', [fast]: '4Gi' });
  values.StorageClasses[0].Size = 2;
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual({ [lb]: '9007199254740993', [fast]: '2Gi' });
});

test('adds the first limit to an existing quota even if Kubernetes omitted the empty hard map', () => {
  const values = read(undefined);
  const before = convert(values);
  values.UseLoadBalancersQuota = true;
  values.LoadBalancersLimit = 0;
  const patch = Converter.patchPayload(before, convert(values));
  const result = applyPatch({ spec: {} }, patch, true).newDocument;
  expect(result.spec).toEqual({ hard: { [lb]: '0' } });
});

test('refuses duplicate storage classes and invalid read-only overrides', () => {
  const row = { Name: 'slow', Selected: true, Size: 1, SizeUnit: 'Gi' };
  expect(() => convert(form({ StorageClasses: [row, { ...row, Size: 2 }] }))).toThrow();
  expect(() => convert(form({ StorageClasses: [{ ...row, Size: -1, ReadOnlyLimit: '99Gi' }] }))).toThrow();
});

test('keeps unrelated keys when all visible quotas are unset and deletes only the last managed limit', () => {
  const values = read({ 'limits.cpu': '1', 'requests.cpu': '1', [slow]: '10Gi', [lb]: '0', pods: '10' });
  values.HasQuota = false;
  values.StorageClasses[1].Selected = false;
  values.UseLoadBalancersQuota = false;
  expect(Converter.createPayload(convert(values)).spec.hard).toEqual({ pods: '10' });
  const last = read({ [lb]: '0' });
  last.UseLoadBalancersQuota = false;
  expect(convert(last)).toBeUndefined();
});

test.each([undefined, null, '', '2', -1, 0.25, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects invalid enabled counts and sizes (%p)', (value) => {
  expect(() => convert(form({ UseLoadBalancersQuota: true, LoadBalancersLimit: value }))).toThrow();
  expect(() => convert(form({ StorageClasses: [{ Name: 'slow', Selected: true, Size: value, SizeUnit: 'Gi' }] }))).toThrow();
});

test.each([{ Name: 'bad/name' }, { Name: '..' }, { Name: 'other..class' }, { Name: 'class'.repeat(51) }, { SizeUnit: 'invalid' }, { Size: 8589934592 }])(
  'rejects malformed or oversized storage limits (%p)',
  (overrides) => {
    expect(() => convert(form({ StorageClasses: [{ Name: 'slow', Selected: true, Size: 1, SizeUnit: 'Gi', ...overrides }] }))).toThrow();
  }
);
