import { fireEvent, render } from '@testing-library/react';

import { SettingsViewModel } from '@/portainer/models/settings';
import { commandsTabs } from '@/react/edge/components/EdgeScriptForm/scripts';

import { DeploymentScripts as Docker } from './WizardDocker/AgentTab/DeploymentScripts';
import { DeploymentScripts as Kubernetes } from './WizardKubernetes/DeploymentScripts';

const mockSettings = {
  AgentSecretConfigured: true,
  AgentSecret: 'ignored-value',
  OAuthSettings: {},
};

jest.mock('@/portainer/settings/queries', () => ({
  useSettings: (select: (settings: typeof mockSettings) => boolean) => ({
    isSuccess: true,
    data: select(mockSettings),
  }),
}));

jest.mock('@/portainer/services/api/status.service', () => ({
  useStatus: () => ({ isSuccess: true, data: '2.14.2' }),
}));

test.each([true, false])(
  'agent commands with AgentSecretConfigured=%s',
  (configured) => {
    mockSettings.AgentSecretConfigured = configured;
    const settings = new SettingsViewModel(mockSettings);
    expect(settings.AgentSecretConfigured).toBe(configured);
    expect(settings).not.toHaveProperty('AgentSecret');

    const writeText = jest.fn();
    Object.assign(navigator, { clipboard: { writeText } });
    const { container, getByText, rerender } = render(<Docker />);
    function copy() {
      fireEvent.click(getByText('Copy command'));
      expect(writeText).toHaveBeenCalledTimes(1);
      const [command] = writeText.mock.calls[0];
      writeText.mockClear();
      expect(container.textContent).not.toContain('ignored-value');
      expect(container.textContent?.includes('same value')).toBe(configured);
      expect(command).not.toContain('AGENT_SECRET=');
      return command;
    }
    expect(copy().includes('${AGENT_SECRET:?')).toBe(configured);
    fireEvent.click(getByText('Windows'));
    expect(copy().includes('if ($env:AGENT_SECRET)')).toBe(configured);

    rerender(<Kubernetes />);
    expect(copy().includes('kubectl apply')).toBe(!configured);
    fireEvent.click(getByText('Kubernetes via node port'));
    expect(copy().includes('kubectl apply')).toBe(!configured);
  }
);

test.each(Object.keys(commandsTabs))(
  'Edge %s requires a local secret only when configured',
  (name) => {
    const { command, id } = commandsTabs[name];
    const windows = name.includes('Window');
    function build(configured: boolean) {
      return command(
        '2.14.2',
        'key',
        {
          allowSelfSignedCertificates: false,
          os: windows ? 'win' : 'linux',
          platform: id,
          authEnabled: false,
          nomadToken: '',
          envVars: 'DEBUG=1,AGENT_SECRET=ignored-value',
        },
        'id',
        configured
      );
    }
    const script = build(true);
    expect(script).toContain(
      windows ? 'if ($env:AGENT_SECRET)' : '${AGENT_SECRET:?'
    );
    expect(script).toContain(
      id === 'k8s' ? '"$AGENT_SECRET" "DEBUG=1"' : '-e AGENT_SECRET '
    );
    expect(script).not.toContain('ignored-value');
    expect(build(false)).not.toMatch(/AGENT_SECRET|undefined/);
  }
);
