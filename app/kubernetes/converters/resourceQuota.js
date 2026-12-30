import * as JsonPatch from 'fast-json-patch';
import filesizeParser from 'filesize-parser';

import {
  KubernetesResourceQuota,
  KubernetesPortainerResourceQuotaCPULimit,
  KubernetesPortainerResourceQuotaMemoryLimit,
  KubernetesPortainerResourceQuotaCPURequest,
  KubernetesPortainerResourceQuotaMemoryRequest,
  KubernetesResourceQuotaDefaults,
  LoadBalancerQuotaKey,
  StorageQuotaSuffix,
} from 'Kubernetes/models/resource-quota/models';
import { KubernetesResourceQuotaCreatePayload } from 'Kubernetes/models/resource-quota/payloads';
import KubernetesResourceQuotaHelper, { isValidCount, parseCount, storageQuotaRows, validResourceQuota } from 'Kubernetes/helpers/resourceQuotaHelper';
import { KubernetesPortainerResourcePoolNameLabel, KubernetesPortainerResourcePoolOwnerLabel } from 'Kubernetes/models/resource-pool/models';
import KubernetesResourceReservationHelper from 'Kubernetes/helpers/resourceReservationHelper';
import { KubernetesResourcePoolFormValues } from 'Kubernetes/models/resource-pool/formValues';

function setComputeLimit(hard, limit, request, value) {
  if (value) {
    hard[limit] = value;
    hard[request] = value;
  } else {
    delete hard[limit];
    delete hard[request];
  }
}

class KubernetesResourceQuotaConverter {
  static apiToResourceQuota(data, yaml) {
    const res = new KubernetesResourceQuota();
    res.Id = data.metadata.uid;
    res.Namespace = data.metadata.namespace;
    res.Name = data.metadata.name;
    res.Hard = { ...((data.spec && data.spec.hard) || {}) };
    if (res.Hard[KubernetesPortainerResourceQuotaCPULimit]) {
      res.CpuLimit = KubernetesResourceReservationHelper.parseCPU(res.Hard[KubernetesPortainerResourceQuotaCPULimit]);
    }
    if (res.Hard[KubernetesPortainerResourceQuotaMemoryLimit]) {
      res.MemoryLimit = filesizeParser(res.Hard[KubernetesPortainerResourceQuotaMemoryLimit], { base: 10 });
    }

    const used = (data.status && data.status.used) || {};
    if (used[KubernetesPortainerResourceQuotaMemoryLimit]) {
      res.MemoryLimitUsed = filesizeParser(used[KubernetesPortainerResourceQuotaMemoryLimit], { base: 10 });
    }

    if (used[KubernetesPortainerResourceQuotaCPULimit]) {
      res.CpuLimitUsed = KubernetesResourceReservationHelper.parseCPU(used[KubernetesPortainerResourceQuotaCPULimit]);
    }
    res.Yaml = yaml ? yaml.data : '';
    res.Labels = { ...(data.metadata.labels || {}) };
    res.ResourcePoolName = data.metadata.labels ? data.metadata.labels[KubernetesPortainerResourcePoolNameLabel] : '';
    res.ResourcePoolOwner = data.metadata.labels ? data.metadata.labels[KubernetesPortainerResourcePoolOwnerLabel] : '';
    return res;
  }

  static createPayload(quota) {
    const res = new KubernetesResourceQuotaCreatePayload();
    res.metadata.name = KubernetesResourceQuotaHelper.generateResourceQuotaName(quota.Namespace);
    res.metadata.namespace = quota.Namespace;
    res.metadata.labels = { ...(quota.Labels || {}) };
    if (quota.Hard) {
      res.spec.hard = { ...quota.Hard };
    } else {
      setComputeLimit(res.spec.hard, KubernetesPortainerResourceQuotaCPULimit, KubernetesPortainerResourceQuotaCPURequest, quota.CpuLimit);
      setComputeLimit(res.spec.hard, KubernetesPortainerResourceQuotaMemoryLimit, KubernetesPortainerResourceQuotaMemoryRequest, quota.MemoryLimit);
    }
    res.metadata.labels[KubernetesPortainerResourcePoolNameLabel] = quota.ResourcePoolName;
    if (quota.ResourcePoolOwner) {
      res.metadata.labels[KubernetesPortainerResourcePoolOwnerLabel] = quota.ResourcePoolOwner;
    }
    return res;
  }

  static updatePayload(quota) {
    const res = KubernetesResourceQuotaConverter.createPayload(quota);
    res.metadata.uid = quota.Id;
    return res;
  }

  static patchPayload(oldQuota, newQuota) {
    const oldPayload = KubernetesResourceQuotaConverter.createPayload(oldQuota);
    const newPayload = KubernetesResourceQuotaConverter.createPayload(newQuota);
    // Kubernetes omits empty maps, so a patch adding the first key needs its parent.
    if (!Object.keys(oldPayload.spec.hard).length && Object.keys(newPayload.spec.hard).length) {
      delete oldPayload.spec.hard;
    }
    return JsonPatch.compare(oldPayload, newPayload);
  }

  static quotaToResourcePoolFormValues(quota, storageClasses) {
    const res = new KubernetesResourcePoolFormValues(KubernetesResourceQuotaDefaults);
    res.Name = quota.Namespace;
    res.CpuLimit = quota.CpuLimit;
    res.MemoryLimit = KubernetesResourceReservationHelper.megaBytesValue(quota.MemoryLimit);
    if (res.CpuLimit || res.MemoryLimit) {
      res.HasQuota = true;
    }
    const hard = quota.Hard || {};
    res.OriginalQuota = { Hard: hard, Labels: quota.Labels, CpuLimit: res.CpuLimit, MemoryLimit: res.MemoryLimit };
    res.StorageClasses = storageQuotaRows(storageClasses, hard);
    if (hard[LoadBalancerQuotaKey] !== undefined) {
      res.UseLoadBalancersQuota = true;
      const count = parseCount(hard[LoadBalancerQuotaKey]);
      if (isValidCount(count)) {
        res.LoadBalancersLimit = count;
      } else {
        res.ReadOnlyLoadBalancersLimit = hard[LoadBalancerQuotaKey];
      }
    }
    return res;
  }

  static resourcePoolFormValuesToResourceQuota(formValues) {
    if (!validResourceQuota(formValues)) {
      throw new Error('Invalid namespace resource quota');
    }
    const quota = new KubernetesResourceQuota(formValues.Name);
    const original = formValues.OriginalQuota;
    const hard = { ...(original && original.Hard) };
    if (formValues.HasQuota) {
      quota.CpuLimit = formValues.CpuLimit;
      quota.MemoryLimit = KubernetesResourceReservationHelper.bytesValue(formValues.MemoryLimit);
    }
    // Keep the API's exact quantities and asymmetric request/limit pairs until edited.
    if (!original || original.CpuLimit !== quota.CpuLimit) {
      setComputeLimit(hard, KubernetesPortainerResourceQuotaCPULimit, KubernetesPortainerResourceQuotaCPURequest, quota.CpuLimit);
    }
    if (!original || original.MemoryLimit !== (formValues.HasQuota ? formValues.MemoryLimit : 0)) {
      setComputeLimit(hard, KubernetesPortainerResourceQuotaMemoryLimit, KubernetesPortainerResourceQuotaMemoryRequest, quota.MemoryLimit);
    }
    if (!formValues.UseLoadBalancersQuota) {
      delete hard[LoadBalancerQuotaKey];
    } else if (formValues.ReadOnlyLoadBalancersLimit === undefined && formValues.LoadBalancersLimit !== parseCount(hard[LoadBalancerQuotaKey])) {
      hard[LoadBalancerQuotaKey] = String(formValues.LoadBalancersLimit);
    }
    for (const row of formValues.StorageClasses || []) {
      const key = row.Name + StorageQuotaSuffix;
      if (!row.Selected) {
        delete hard[key];
      } else if (row.ReadOnlyLimit === undefined && !(row.Size === 0 && /^0([a-zA-Z]*)$/.test(hard[key]))) {
        hard[key] = row.Size === 0 || row.SizeUnit === 'B' ? String(row.Size) : row.Size + row.SizeUnit;
      }
    }
    if (!Object.keys(hard).length && (!original || Object.keys(original.Hard).length)) {
      return undefined;
    }
    quota.Hard = hard;
    quota.Labels = original && original.Labels;
    quota.ResourcePoolName = formValues.Name;
    quota.ResourcePoolOwner = formValues.Owner;
    return quota;
  }
}

export default KubernetesResourceQuotaConverter;
