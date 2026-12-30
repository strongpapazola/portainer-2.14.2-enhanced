import { FeatureState } from '@/portainer/feature-flags/enums';
import { selectShow } from '@/portainer/feature-flags/feature-flags.service';
import { RegistryTypes } from '@/portainer/models/registryTypes';

import RegistryBrowserController from './registryBrowserController';

jest.mock('@/portainer/feature-flags/feature-flags.service', () => ({ selectShow: jest.fn() }));

const digest = 'sha256:' + 'b'.repeat(64);

function browser({ admin = true, type = RegistryTypes.CUSTOM, canDelete = true } = {}) {
  const service = {
    registry: jest.fn().mockResolvedValue({ Id: 7, Type: type, Name: 'Local' }),
    repositories: jest
      .fn()
      .mockResolvedValueOnce({ items: ['team/app'], next: 'team/app' })
      .mockResolvedValue({ items: ['web'], next: '' }),
    tags: jest
      .fn()
      .mockResolvedValueOnce({ items: ['latest'], next: 'latest' })
      .mockResolvedValue({ items: ['v2'], next: '' }),
    manifest: jest.fn().mockResolvedValue({ digest, canDelete }),
    deleteManifest: jest.fn().mockResolvedValue(undefined),
  };
  const modal = { confirmDeletionAsync: jest.fn() };
  const notifications = { success: jest.fn(), error: jest.fn() };
  const ctrl = new RegistryBrowserController((fn) => fn(), { params: { id: '7' } }, service, modal, notifications, { isAdmin: () => admin });
  return { ctrl, service, modal };
}

beforeEach(() => {
  selectShow.mockReturnValue(FeatureState.VISIBLE);
});

it('blocks direct navigation by non-admins, limited editions and unsupported registries', async () => {
  const member = browser({ admin: false });
  await member.ctrl.$onInit();
  expect(member.service.repositories).not.toHaveBeenCalled();
  const unsupported = browser({ type: RegistryTypes.DOCKERHUB });
  await unsupported.ctrl.$onInit();
  expect(unsupported.service.repositories).not.toHaveBeenCalled();
  selectShow.mockReturnValue(FeatureState.LIMITED_BE);
  const limited = browser();
  await limited.ctrl.$onInit();
  expect(limited.service.repositories).not.toHaveBeenCalled();
});

it('pages repositories and tags independently, clearing tag details on page changes', async () => {
  const { ctrl, service } = browser();
  await ctrl.$onInit();
  expect(ctrl.repositories).toEqual(['team/app']);
  await ctrl.selectRepository('team/app');
  await ctrl.selectTag('latest');
  expect(ctrl.manifest.digest).toBe(digest);
  await ctrl.loadTags();
  expect(service.tags).toHaveBeenLastCalledWith(7, 'team/app', { limit: 25, last: 'latest' });
  expect(ctrl.tags).toEqual(['v2']);
  expect(ctrl.manifest).toBeNull();
  await ctrl.loadRepositories();
  expect(service.repositories).toHaveBeenLastCalledWith(7, { limit: 25, last: 'team/app' });
  expect(ctrl.repositories).toEqual(['web']);
  expect(ctrl.tags).toEqual([]);
  await ctrl.loadRepositories('previous');
  expect(service.repositories).toHaveBeenLastCalledWith(7, { limit: 25, last: '' });
});

it('confirms the exact digest and warns about other tags before deleting and refreshing', async () => {
  const { ctrl, service, modal } = browser();
  await ctrl.$onInit();
  await ctrl.selectRepository('team/app');
  await ctrl.selectTag('latest');
  modal.confirmDeletionAsync.mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  await ctrl.deleteManifest();
  expect(modal.confirmDeletionAsync).toHaveBeenCalledWith(expect.stringContaining(digest));
  expect(modal.confirmDeletionAsync).toHaveBeenCalledWith(expect.stringContaining('all tags'));
  expect(service.deleteManifest).not.toHaveBeenCalled();
  await ctrl.deleteManifest();
  expect(service.deleteManifest).toHaveBeenCalledWith(7, 'team/app', 'latest', digest);
  expect(ctrl.tags).toEqual(['v2']);
  expect(ctrl.manifest).toBeNull();
});

it('prevents a second delete while confirmation is open and disables deletion after a registry refusal', async () => {
  const { ctrl, service, modal } = browser();
  await ctrl.$onInit();
  await ctrl.selectRepository('team/app');
  await ctrl.selectTag('latest');
  modal.confirmDeletionAsync.mockResolvedValue(true);
  service.deleteManifest.mockRejectedValue({ status: 405 });
  await Promise.all([ctrl.deleteManifest(), ctrl.deleteManifest()]);
  expect(service.deleteManifest).toHaveBeenCalledTimes(1);
  expect(ctrl.manifest.canDelete).toBe(false);
  await ctrl.deleteManifest();
  expect(modal.confirmDeletionAsync).toHaveBeenCalledTimes(1);
});

it('never offers an unverified manifest for deletion', async () => {
  const { ctrl, service, modal } = browser({ canDelete: false });
  await ctrl.$onInit();
  await ctrl.selectRepository('team/app');
  await ctrl.selectTag('latest');
  await ctrl.deleteManifest();
  expect(modal.confirmDeletionAsync).not.toHaveBeenCalled();
  expect(service.deleteManifest).not.toHaveBeenCalled();
});

it('keeps deletion disabled when the same registry denies the method', async () => {
  const { ctrl, service, modal } = browser();
  await ctrl.$onInit();
  await ctrl.selectRepository('team/app');
  await ctrl.selectTag('latest');
  modal.confirmDeletionAsync.mockResolvedValue(true);
  service.deleteManifest.mockRejectedValue({ status: 405 });
  await ctrl.deleteManifest();
  service.manifest.mockResolvedValueOnce({ digest, canDelete: true });
  await ctrl.selectTag('latest');
  expect(ctrl.manifest.canDelete).toBe(false);
});
