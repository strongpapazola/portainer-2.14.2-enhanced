import { FeatureId, FeatureState } from '@/portainer/feature-flags/enums';
import { selectShow } from '@/portainer/feature-flags/feature-flags.service';
import { RegistryTypes } from '@/portainer/models/registryTypes';

function pageCursors(current, direction) {
  if (direction === 'reset') {
    return [''];
  }
  if (direction === 'previous') {
    return current.cursors.slice(0, -1);
  }
  return [...current.cursors, current.next];
}

export default class RegistryBrowserController {
  /* @ngInject */
  constructor($async, $state, RegistryService, ModalService, Notifications, Authentication) {
    Object.assign(this, { $async, $state, RegistryService, ModalService, Notifications, Authentication });
    this.repositories = [];
    this.tags = [];
  }

  $onInit() {
    this.registryId = Number(this.$state.params.id);
    if (!this.Authentication.isAdmin() || selectShow(FeatureId.REGISTRY_MANAGEMENT) !== FeatureState.VISIBLE || !Number.isSafeInteger(this.registryId) || this.registryId <= 0) {
      this.error = 'Registry browsing is unavailable.';
      return;
    }
    return this.run(async () => {
      const registry = await this.RegistryService.registry(this.registryId);
      if (registry.Type !== RegistryTypes.CUSTOM) {
        this.error = 'Only custom Docker Registry v2 registries support browsing.';
        return;
      }
      this.registry = registry;
      await this.fetchPage('repositories', 'reset');
    });
  }

  // Serialize navigation and confirmation so a late response cannot replace the selected digest.
  run(action) {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.error = '';
    return this.$async(async () => {
      try {
        await action();
      } catch (err) {
        this.error = (err.data && err.data.message) || 'Unable to complete the registry operation.';
      } finally {
        this.busy = false;
      }
    });
  }

  async fetchPage(collection, direction, repository) {
    const isTags = collection === 'tags';
    const cursors = pageCursors(isTags ? this.tagPage : this.repositoryPage, direction);
    const params = { limit: 25, last: cursors[cursors.length - 1] };
    const page = isTags ? await this.RegistryService.tags(this.registryId, repository, params) : await this.RegistryService.repositories(this.registryId, params);

    this.selectedTag = null;
    this.manifest = null;
    this.selectedRepository = repository;
    if (isTags) {
      this.tags = page.items;
      this.tagPage = { cursors, next: page.next };
    } else {
      this.repositories = page.items;
      this.repositoryPage = { cursors, next: page.next };
      this.tags = [];
      this.tagPage = null;
    }
  }

  loadRepositories(direction = 'next') {
    return this.run(() => this.fetchPage('repositories', direction));
  }

  selectRepository(repository) {
    return this.run(() => this.fetchPage('tags', 'reset', repository));
  }

  loadTags(direction = 'next') {
    return this.run(() => this.fetchPage('tags', direction, this.selectedRepository));
  }

  selectTag(tag) {
    return this.run(async () => {
      this.manifest = null;
      this.selectedTag = tag;
      this.manifest = await this.RegistryService.manifest(this.registryId, this.selectedRepository, tag);
      if (this.deletionUnsupported) {
        this.manifest.canDelete = false;
      }
    });
  }

  deleteManifest() {
    if (!this.manifest || !this.manifest.canDelete || !this.manifest.digest) {
      return;
    }
    return this.run(async () => {
      const { selectedRepository: repository, selectedTag: tag } = this;
      const { digest } = this.manifest;
      const confirmed = await this.ModalService.confirmDeletionAsync(
        `Delete manifest ${digest} for ${repository}:${tag}? This removes all tags in this repository that point to this digest. This cannot be undone.`
      );
      if (!confirmed) {
        return;
      }
      try {
        await this.RegistryService.deleteManifest(this.registryId, repository, tag, digest);
      } catch (err) {
        if ([403, 404, 405, 409].includes(err.status)) {
          this.manifest.canDelete = false;
          this.deletionUnsupported = err.status === 405;
        }
        throw err;
      }
      this.Notifications.success('Registry accepted manifest deletion');
      this.selectedTag = null;
      this.manifest = null;
      this.tags = [];
      this.tagPage = null;
      await this.fetchPage('tags', 'reset', repository);
    });
  }
}
