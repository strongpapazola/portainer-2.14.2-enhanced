import angular from 'angular';
import { FeatureId } from '@/portainer/feature-flags/enums';
import { isLimitedToBE } from '@/portainer/feature-flags/feature-flags.service';
import { isValidCount, isValidStorageLimit, storageSizeUnits } from 'Kubernetes/helpers/resourceQuotaHelper';

class NamespaceQuotasController {
  /* @ngInject */
  constructor($scope) {
    this.lbFeatureId = FeatureId.K8S_RESOURCE_POOL_LB_QUOTA;
    this.lbLimited = isLimitedToBE(this.lbFeatureId);
    this.storageLimited = isLimitedToBE(FeatureId.K8S_RESOURCE_POOL_STORAGE_QUOTA);
    this.units = storageSizeUnits;
    this.isValidCount = isValidCount;
    this.isValidStorageLimit = isValidStorageLimit;

    this.onToggleLoadBalancers = (enabled) => {
      $scope.$evalAsync(() => {
        this.formValues.UseLoadBalancersQuota = enabled;
      });
    };
    this.onToggleStorage = (name, enabled) => {
      $scope.$evalAsync(() => {
        const row = this.formValues.StorageClasses.find((item) => item.Name === name);
        row.Selected = enabled;
      });
    };
  }
}

angular.module('portainer.kubernetes').component('kubernetesNamespaceQuotas', {
  templateUrl: './namespace-quotas.html',
  controller: NamespaceQuotasController,
  bindings: { formValues: '<' },
});
