import { useState } from 'react';

import { CopyButton } from '@/portainer/components/Button/CopyButton';
import { Code } from '@/portainer/components/Code';
import { FormSectionTitle } from '@/portainer/components/form-components/FormSectionTitle';
import { NavTabs } from '@/portainer/components/NavTabs/NavTabs';
import { kubernetesCommand } from '@/portainer/views/endpoints/agentCommands';
import { useAgentDetails } from '@/portainer/environments/queries/useAgentDetails';

const deployments = [
  {
    id: 'k8sLoadBalancer',
    label: 'Kubernetes via load balancer',
    service: 'lb',
  },
  {
    id: 'k8sNodePort',
    label: 'Kubernetes via node port',
    service: 'nodeport',
  },
] as const;

export function DeploymentScripts() {
  const [deployType, setDeployType] = useState<string>(deployments[0].id);

  const agentDetailsQuery = useAgentDetails();

  if (!agentDetailsQuery) {
    return null;
  }

  const { agentVersion, agentSecretConfigured } = agentDetailsQuery;

  const options = deployments.map((c) => {
    const code = kubernetesCommand(
      agentVersion,
      c.service,
      agentSecretConfigured,
      'ee'
    );

    return {
      id: c.id,
      label: c.label,
      children: (
        <>
          <Code>{code}</Code>
          <CopyButton copyText={code}>Copy command</CopyButton>
        </>
      ),
    };
  });

  return (
    <>
      <FormSectionTitle>Information</FormSectionTitle>

      <div className="form-group">
        <span className="col-sm-12 text-muted small">
          Ensure that you have deployed the Portainer agent in your cluster
          first. Refer to the platform related command below to deploy it.
        </span>
      </div>

      {agentSecretConfigured && (
        <p className="text-muted small my-6">
          Download the manifest and set <code>AGENT_SECRET</code> on the agent
          container to the same value as on the Portainer server using a
          Kubernetes Secret. Then run{' '}
          <code>kubectl apply -f portainer-agent-k8s.yaml</code>.
        </p>
      )}

      <NavTabs
        options={options}
        onSelect={(id: string) => setDeployType(id)}
        selectedId={deployType}
      />
    </>
  );
}
