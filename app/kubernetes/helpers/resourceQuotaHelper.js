import { KubernetesPortainerResourceQuotaPrefix, LoadBalancerQuotaKey, StorageQuotaSuffix } from 'Kubernetes/models/resource-quota/models';

const storageUnits = { Gi: 2 ** 30, Mi: 2 ** 20, Ti: 2 ** 40, Ki: 2 ** 10, Pi: 2 ** 50, Ei: 2 ** 60, G: 1e9, M: 1e6, T: 1e12, k: 1e3, P: 1e15, E: 1e18, B: 1 };
export const storageSizeUnits = Object.keys(storageUnits);

function isStorageClassName(name) {
  return typeof name === 'string' && name.length <= 253 && name.split('.').every((part) => /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(part));
}

export function isValidCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

// Kubernetes can serialize whole counts using SI suffixes, for example 1000 as 1k.
export function parseCount(raw) {
  const match = /^(\d+)([a-zA-Z]+)$/.exec(raw);
  return match ? Number(match[1]) * storageUnits[match[2]] : Number(raw);
}

export function isValidStorageLimit({ Size, SizeUnit }) {
  return isValidCount(Size) && storageSizeUnits.includes(SizeUnit) && Size * storageUnits[SizeUnit] < 2 ** 63;
}

export function storageQuotaRows(storageClasses, hard = {}) {
  const names = new Set((storageClasses || []).map((sc) => sc.Name).filter(isStorageClassName));
  // Keep quotas visible even when the class is no longer configured in Portainer.
  Object.keys(hard).forEach((key) => {
    if (key.endsWith(StorageQuotaSuffix)) {
      const name = key.slice(0, -StorageQuotaSuffix.length);
      if (isStorageClassName(name)) {
        names.add(name);
      }
    }
  });
  return Array.from(names, (Name) => {
    const raw = hard[Name + StorageQuotaSuffix];
    const row = { Name, Selected: raw !== undefined, Size: undefined, SizeUnit: 'Gi' };
    if (row.Selected) {
      const match = /^(\d+)([a-zA-Z]*)$/.exec(raw);
      if (match) {
        row.Size = Number(match[1]);
        row.SizeUnit = match[2] || (row.Size === 0 ? 'Gi' : 'B');
      }
      if (!isValidStorageLimit(row)) {
        // Never round or silently remove an existing quantity outside the editor's range.
        row.ReadOnlyLimit = raw;
      }
    }
    return row;
  });
}

function validAdditionalQuotas(values) {
  const hard = (values.OriginalQuota && values.OriginalQuota.Hard) || {};
  const readOnly = values.ReadOnlyLoadBalancersLimit;
  if (values.UseLoadBalancersQuota && (readOnly === undefined ? !isValidCount(values.LoadBalancersLimit) : readOnly !== hard[LoadBalancerQuotaKey])) {
    return false;
  }
  const rows = values.StorageClasses || [];
  return (
    new Set(rows.map((row) => row.Name)).size === rows.length &&
    rows.every(
      (row) =>
        !row.Selected || (isStorageClassName(row.Name) && (row.ReadOnlyLimit === undefined ? isValidStorageLimit(row) : row.ReadOnlyLimit === hard[row.Name + StorageQuotaSuffix]))
    )
  );
}

export function validResourceQuota(values, state) {
  if (!validAdditionalQuotas(values)) {
    return false;
  }
  if (!values.HasQuota) {
    return true;
  }
  return (
    Number.isFinite(values.CpuLimit) &&
    Number.isFinite(values.MemoryLimit) &&
    values.CpuLimit >= 0 &&
    values.MemoryLimit >= 0 &&
    (!state || (values.CpuLimit <= state.sliderMaxCpu && values.MemoryLimit <= state.sliderMaxMemory)) &&
    (values.CpuLimit > 0 || values.MemoryLimit > 0 || values.UseLoadBalancersQuota || (values.StorageClasses || []).some((row) => row.Selected))
  );
}

export function additionalQuotaReduced(before, after) {
  if (after.UseLoadBalancersQuota && (!before.UseLoadBalancersQuota || after.LoadBalancersLimit < before.LoadBalancersLimit)) {
    return true;
  }
  return after.StorageClasses.some((row) => {
    if (!row.Selected || row.ReadOnlyLimit !== undefined) {
      return false;
    }
    const old = before.StorageClasses.find((item) => item.Name === row.Name);
    return !old || !old.Selected || row.Size * storageUnits[row.SizeUnit] < old.Size * storageUnits[old.SizeUnit];
  });
}

class KubernetesResourceQuotaHelper {
  static generateResourceQuotaName(name) {
    return KubernetesPortainerResourceQuotaPrefix + name;
  }

  static formatBytes(bytes, decimals = 0, base10 = true) {
    const res = {
      Size: 0,
      SizeUnit: 'B',
    };

    if (bytes === 0) {
      return res;
    }

    const k = base10 ? 1000 : 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB'];

    const i = Math.floor(Math.log(bytes) / Math.log(k));

    return {
      Size: parseFloat((bytes / Math.pow(k, i)).toFixed(dm)),
      SizeUnit: sizes[i],
    };
  }
}

export default KubernetesResourceQuotaHelper;
