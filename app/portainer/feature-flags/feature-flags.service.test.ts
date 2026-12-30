import { Edition, FeatureId, FeatureState } from './enums';
import { init, selectShow } from './feature-flags.service';

test('the fork exposes integrated capabilities without enabling unrelated enterprise controls', async () => {
  await init(Edition.CE);
  [
    FeatureId.K8S_RESOURCE_POOL_LB_QUOTA,
    FeatureId.K8S_RESOURCE_POOL_STORAGE_QUOTA,
    FeatureId.S3_BACKUP_SETTING,
    FeatureId.REGISTRY_MANAGEMENT,
    FeatureId.TEAM_MEMBERSHIP,
    FeatureId.RBAC_ROLES,
    FeatureId.ACTIVITY_AUDIT,
  ].forEach((feature) => expect(selectShow(feature)).toEqual(FeatureState.VISIBLE));

  [FeatureId.EXTERNAL_AUTH_LDAP, FeatureId.HIDE_INTERNAL_AUTH, FeatureId.K8S_CREATE_FROM_KUBECONFIG].forEach((feature) =>
    expect(selectShow(feature)).toEqual(FeatureState.LIMITED_BE)
  );
});
