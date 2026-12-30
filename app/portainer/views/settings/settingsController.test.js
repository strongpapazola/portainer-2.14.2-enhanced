import { readFileSync } from 'fs';
import { join } from 'path';
import angular from 'angular';

import { Edition } from '@/portainer/feature-flags/enums';
import { init } from '@/portainer/feature-flags/feature-flags.service';

jest.mock('@/portainer/components/BoxSelector', () => ({ buildOption: jest.fn() }));

beforeAll(async () => {
  angular.module('portainer.app', []);
  require('./settingsController');
  await init(Edition.CE);
});

function render(status, admin = true, demo = false) {
  const injector = angular.injector(['ng', 'portainer.app']);
  const scope = injector.get('$rootScope').$new();
  const q = injector.get('$q');
  const backup = {
    getS3Settings: jest.fn(() => q.resolve(status)),
    saveS3Settings: jest.fn((schedule) => q.resolve({ ...status, ...schedule })),
    exportBackup: jest.fn(() => q.resolve()),
  };
  injector.get('$controller')('SettingsController', {
    $scope: scope,
    $state: {},
    Authentication: { isAdmin: () => admin },
    StateManager: { getState: () => ({ application: { demoEnvironment: { enabled: demo } } }) },
    SettingsService: { settings: () => q.resolve({ LogoURL: '' }) },
    BackupService: backup,
    Notifications: { success: jest.fn(), error: jest.fn() },
    FileSaver: {},
    Blob: {},
  });
  const template = readFileSync(join(__dirname, 'settings.html'), 'utf8');
  const card = template.slice(template.indexOf('<div class="row" ng-if="state.canBackUp'));
  const element = injector.get('$compile')('<div>' + card + '</div>')(scope)[0];
  scope.$digest();
  expect(backup.getS3Settings).not.toHaveBeenCalled();
  scope.onBackupOptionsChange('s3');
  scope.$digest();
  return { scope, backup, element };
}

test('CE renders the S3 schedule and sends only the selected schedule or an empty run request', () => {
  const { scope, backup, element } = render({ Enabled: false, Configured: true });
  expect(element.textContent).toContain('Automatic backups are off');
  expect(element.querySelector('input[type="password"]')).toBeNull();
  scope.onToggleAutoBackups(true);
  scope.$digest();
  expect(element.querySelector('#cron_rule').value).toBe('0 2 * * *');
  scope.formValues.password = 'local-only';
  scope.saveS3BackupSettings();
  scope.$digest();
  expect(backup.saveS3Settings).toHaveBeenCalledWith({ Enabled: true, Cron: '0 2 * * *' });
  scope.exportBackup();
  scope.$digest();
  expect(backup.exportBackup).toHaveBeenCalledWith({});
  expect(scope.formValues.scheduleAutomaticBackups).toBe(true);
  scope.$destroy();
});

test('missing configuration disables manual backups and explains how to set up the mount', () => {
  const { scope, element } = render({ Configured: false, Enabled: false });
  expect(element.textContent).toContain('PORTAINER_BACKUP_S3_FILE');
  expect(element.querySelector('[ng-click="exportBackup()"]').disabled).toBe(true);
  expect(element.querySelector('[ng-click="saveS3BackupSettings()"]')).toBeNull();
  scope.$destroy();
});

test('shows progress, failure and next run in UTC', () => {
  const { scope, element } = render({
    Configured: true,
    Enabled: true,
    Running: true,
    Failed: true,
    Error: 'S3 upload failed',
    TimestampUTC: '2026-03-04T20:01:00Z',
    NextRunUTC: '2026-03-05T02:00:00Z',
  });
  expect(element.textContent).toContain('A backup is in progress');
  expect(element.textContent).toContain('failed at 2026-03-04 20:01:00 UTC. S3 upload failed');
  expect(element.textContent).toContain('Next scheduled run at 2026-03-05 02:00:00 UTC');
  expect(element.querySelector('[ng-click="exportBackup()"]').disabled).toBe(true);
  scope.$destroy();
});

test.each([
  [false, false],
  [true, true],
])('no backup controls or requests for admin=%s demo=%s', (admin, demo) => {
  const { scope, backup, element } = render({}, admin, demo);
  expect(backup.getS3Settings).not.toHaveBeenCalled();
  expect(element.querySelector('form')).toBeNull();
  scope.$destroy();
});
