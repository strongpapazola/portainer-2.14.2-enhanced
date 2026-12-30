import angular from 'angular';

import { buildOption } from '@/portainer/components/BoxSelector';
import { FeatureId } from '@/portainer/feature-flags/enums';
import { isLimitedToBE } from '@/portainer/feature-flags/feature-flags.service';

angular.module('portainer.app').controller('SettingsController', [
  '$scope',
  '$state',
  'Notifications',
  'SettingsService',
  'StateManager',
  'BackupService',
  'FileSaver',
  'Authentication',
  '$timeout',
  'Blob',
  function ($scope, $state, Notifications, SettingsService, StateManager, BackupService, FileSaver, Authentication, $timeout) {
    $scope.backupOptions = [
      buildOption('backup_file', 'fa fa-download', 'Download backup file', '', 'file'),
      buildOption('backup_s3', 'fa fa-upload', 'Store in S3', 'Define a cron schedule', 's3', FeatureId.S3_BACKUP_SETTING),
    ];

    $scope.state = {
      isDemo: false,
      actionInProgress: false,
      availableKubeconfigExpiryOptions: [
        {
          key: '1 day',
          value: '24h',
        },
        {
          key: '7 days',
          value: `${24 * 7}h`,
        },
        {
          key: '30 days',
          value: `${24 * 30}h`,
        },
        {
          key: '1 year',
          value: `${24 * 30 * 12}h`,
        },
        {
          key: 'No expiry',
          value: '0',
        },
      ],
      backupInProgress: false,
      canBackUp: Authentication.isAdmin(),
      s3Limited: isLimitedToBE(FeatureId.S3_BACKUP_SETTING),
      showHTTPS: !window.ddExtension,
    };

    $scope.BACKUP_FORM_TYPES = { S3: 's3', FILE: 'file' };

    $scope.formValues = {
      customLogo: false,
      labelName: '',
      labelValue: '',
      enableTelemetry: false,
      passwordProtect: false,
      password: '',
      backupFormType: $scope.BACKUP_FORM_TYPES.FILE,
    };

    $scope.onToggleEnableTelemetry = function onToggleEnableTelemetry(checked) {
      $scope.$evalAsync(() => {
        $scope.formValues.enableTelemetry = checked;
      });
    };

    $scope.onToggleCustomLogo = function onToggleCustomLogo(checked) {
      $scope.$evalAsync(() => {
        $scope.formValues.customLogo = checked;
      });
    };

    $scope.onToggleAutoBackups = function onToggleAutoBackups(checked) {
      $scope.$evalAsync(() => {
        $scope.formValues.scheduleAutomaticBackups = checked;
      });
    };

    let poll;
    let destroyed = false;
    $scope.$on('$destroy', () => {
      destroyed = true;
      $timeout.cancel(poll);
    });

    $scope.onBackupOptionsChange = function (type) {
      $timeout.cancel(poll);
      $scope.formValues.backupFormType = type;
      if (type === $scope.BACKUP_FORM_TYPES.S3 && !$scope.state.s3Limited && !$scope.state.isDemo && $scope.state.canBackUp) {
        loadS3Settings(true);
      }
    };

    function showS3Status(data, resetForm) {
      $timeout.cancel(poll);
      $scope.s3 = data;
      if (resetForm) {
        $scope.formValues.scheduleAutomaticBackups = data.Enabled;
        $scope.formValues.cronRule = data.Cron || '0 2 * * *';
      }
      if (data.Running && !destroyed && $scope.formValues.backupFormType === $scope.BACKUP_FORM_TYPES.S3) {
        poll = $timeout(() => loadS3Settings(false), 2000);
      }
    }

    function loadS3Settings(resetForm) {
      $timeout.cancel(poll);
      $scope.state.loadingS3 = true;
      return BackupService.getS3Settings()
        .then((data) => showS3Status(data, resetForm))
        .catch((err) => {
          $scope.s3 = null;
          Notifications.error('Failure', err, 'Unable to retrieve S3 backup status');
        })
        .finally(() => {
          $scope.state.loadingS3 = false;
        });
    }

    $scope.refreshS3 = () => loadS3Settings(!$scope.s3);

    $scope.saveS3BackupSettings = function () {
      const enabled = $scope.formValues.scheduleAutomaticBackups;
      $timeout.cancel(poll);
      $scope.state.savingS3 = true;
      return BackupService.saveS3Settings({ Enabled: enabled, Cron: enabled ? $scope.formValues.cronRule : '' })
        .then((data) => {
          showS3Status(data, true);
          Notifications.success('S3 backup schedule updated');
        })
        .catch((err) => {
          Notifications.error('Failure', err.err || err, 'Unable to save S3 backup schedule');
          return loadS3Settings(false);
        })
        .finally(() => {
          $scope.state.savingS3 = false;
        });
    };

    $scope.exportBackup = function () {
      $scope.state.savingS3 = true;
      return BackupService.exportBackup({})
        .then(() => Notifications.success('S3 backup started'))
        .catch((err) => Notifications.error('Failure', err.err || err, 'Unable to start S3 backup'))
        .finally(() => {
          $scope.state.savingS3 = false;
          return loadS3Settings(false);
        });
    };

    $scope.removeFilteredContainerLabel = function (index) {
      var settings = $scope.settings;
      settings.BlackListedLabels.splice(index, 1);

      updateSettings(settings);
    };

    $scope.addFilteredContainerLabel = function () {
      var settings = $scope.settings;
      var label = {
        name: $scope.formValues.labelName,
        value: $scope.formValues.labelValue,
      };
      settings.BlackListedLabels.push(label);

      updateSettings(settings);
    };

    $scope.downloadBackup = function () {
      const payload = {};
      if ($scope.formValues.passwordProtect) {
        payload.password = $scope.formValues.password;
      }

      $scope.state.backupInProgress = true;

      BackupService.downloadBackup(payload)
        .then(function success(data) {
          const downloadData = new Blob([data.file], { type: 'application/gzip' });
          FileSaver.saveAs(downloadData, data.name);
          Notifications.success('Backup successfully downloaded');
        })
        .catch(function error(err) {
          Notifications.error('Failure', err, 'Unable to download backup');
        })
        .finally(function final() {
          $scope.state.backupInProgress = false;
        });
    };

    $scope.saveApplicationSettings = function () {
      var settings = $scope.settings;

      if (!$scope.formValues.customLogo) {
        settings.LogoURL = '';
      }

      settings.EnableTelemetry = $scope.formValues.enableTelemetry;

      $scope.state.actionInProgress = true;
      updateSettings(settings);
    };

    function updateSettings(settings) {
      SettingsService.update(settings)
        .then(function success() {
          Notifications.success('Settings updated');
          StateManager.updateLogo(settings.LogoURL);
          StateManager.updateSnapshotInterval(settings.SnapshotInterval);
          StateManager.updateEnableTelemetry(settings.EnableTelemetry);
          $state.reload();
        })
        .catch(function error(err) {
          Notifications.error('Failure', err, 'Unable to update settings');
        })
        .finally(function final() {
          $scope.state.actionInProgress = false;
        });
    }

    function initView() {
      const state = StateManager.getState();
      $scope.state.isDemo = state.application.demoEnvironment.enabled;

      SettingsService.settings()
        .then(function success(data) {
          var settings = data;
          $scope.settings = settings;

          if (settings.LogoURL !== '') {
            $scope.formValues.customLogo = true;
          }
          $scope.formValues.enableTelemetry = settings.EnableTelemetry;
        })
        .catch(function error(err) {
          Notifications.error('Failure', err, 'Unable to retrieve application settings');
        });
    }

    initView();
  },
]);
