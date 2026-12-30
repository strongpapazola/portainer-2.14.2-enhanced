import { readFileSync } from 'fs';
import { join } from 'path';
import angular from 'angular';

import { Edition, FeatureId } from '@/portainer/feature-flags/enums';
import { init, isLimitedToBE } from '@/portainer/feature-flags/feature-flags.service';
import { OAuthSettingsViewModel } from '@/portainer/models/settings';

import OAuthSettingsController from './oauth-settings.controller';

beforeAll(() => init(Edition.CE));

function renderForm(data = {}) {
  const injector = angular.injector(['ng']);
  const scope = injector.get('$rootScope').$new();
  const controller = new OAuthSettingsController(scope);
  controller.teams = [{ Id: 2, Name: 'Support' }];
  controller.settings = new OAuthSettingsViewModel({
    OAuthAutoCreateUsers: true,
    DefaultTeamID: 2,
    UserIdentifier: 'sub',
    AccessTokenURI: 'https://provider.test/token',
    ResourceURI: 'https://provider.test/userinfo',
    ...data,
  });
  controller.$onInit();
  scope.$ctrl = controller;
  const template = readFileSync(join(__dirname, 'oauth-settings.html'), 'utf8');
  const form = injector.get('$compile')(template)(scope)[0];
  scope.$digest();
  return { controller, form, scope };
}

test('CE initializes old settings and gates only the team switch with TEAM_MEMBERSHIP', () => {
  const { controller, form, scope } = renderForm();
  expect(controller.limitedFeature).toBe(FeatureId.HIDE_INTERNAL_AUTH);
  expect(isLimitedToBE(controller.limitedFeature)).toBe(true);
  expect(controller.teamMembershipFeature).toBe(FeatureId.TEAM_MEMBERSHIP);
  expect(isLimitedToBE(controller.teamMembershipFeature)).toBe(false);
  expect(form.querySelector('[feature-id="$ctrl.teamMembershipFeature"]')).not.toBeNull();
  expect(form.querySelector('#oauth_default_team')).not.toBeNull();
  expect(controller.teamMappingError()).toBe('');
  controller.onToggleAutoTeamMembership(true);
  scope.$digest();
  expect(form.querySelector('#oauth_default_team')).toBeNull();
  expect(form.querySelector('#oauth_token_claim_name')).not.toBeNull();
  expect(controller.teamMappingError()).toMatch(/claim name/);
  controller.settings.TeamMemberships.OAuthClaimName = 'groups';
  expect(controller.teamMappingError()).toMatch(/100 team mappings/);
  controller.addTeamMembershipMapping();
  const [row] = controller.settings.TeamMemberships.OAuthClaimMappings;
  expect(row.Team).toBeNull();
  expect(controller.teamMappingError()).toMatch(/existing team/);
  row.ClaimValRegex = 'support';
  row.Team = 2;
  scope.$digest();
  expect(controller.teamMappingError()).toBe('');
  expect(form.querySelector('#oauth_group_pattern_0').value).toBe('support');
  controller.removeTeamMembership(0);
  expect(controller.teamMappingError()).toMatch(/100 team mappings/);
  controller.onToggleAutoTeamMembership(false);
  scope.$digest();
  expect(controller.settings.DefaultTeamID).toBe(2);
  expect(controller.teamMappingError()).toBe('');
  scope.$destroy();
});

test('saved mappings survive the settings view model and invalid targets cannot be saved', () => {
  const teamMemberships = { OAuthClaimName: 'groups', OAuthClaimMappings: [{ ClaimValRegex: 'ops|support', Team: 2 }] };
  const { controller, form, scope } = renderForm({ OAuthAutoMapTeamMemberships: true, TeamMemberships: teamMemberships });
  expect(controller.settings.TeamMemberships).toEqual(teamMemberships);
  expect(form.querySelector('#oauth_group_pattern_0').value).toBe('ops|support');
  expect(controller.teamMappingError()).toBe('');
  controller.settings.ResourceURI = 'http://provider.test/me';
  expect(controller.teamMappingError()).toMatch(/HTTPS/);
  controller.settings.TeamMemberships.OAuthClaimMappings[0].Team = 99;
  expect(controller.teamMappingError()).toMatch(/existing team/);
  controller.settings.TeamMemberships.OAuthClaimName = 'sub';
  expect(controller.teamMappingError()).toMatch(/claim name/);
  scope.$destroy();
});
