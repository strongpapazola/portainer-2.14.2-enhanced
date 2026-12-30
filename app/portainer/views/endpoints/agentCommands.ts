import { getAgentShortVersion } from './helpers';

export function requireAgentSecret(command: string, windows = false) {
  if (windows) {
    const script = command.replace(/\\\n/g, '`\n');
    return `if ($env:AGENT_SECRET) {
${script.trim()}
} else { throw 'Set AGENT_SECRET before deployment' }`;
  }

  return `: "\${AGENT_SECRET:?Set AGENT_SECRET before deployment}" && {
  export AGENT_SECRET
${command.trim()}
}`;
}

export function kubernetesCommand(
  version: string,
  service: 'lb' | 'nodeport',
  agentSecretConfigured: boolean,
  edition: 'ce' | 'ee'
) {
  const agentVersion = getAgentShortVersion(version);
  const download = `curl -L https://downloads.portainer.io/${edition}${agentVersion}/portainer-agent-k8s-${service}.yaml -o portainer-agent-k8s.yaml`;
  return agentSecretConfigured
    ? download
    : `${download}; kubectl apply -f portainer-agent-k8s.yaml`;
}

export function linuxCommand(
  agentVersion: string,
  agentSecretConfigured: boolean
) {
  const secret = agentSecretConfigured ? `\\\n  -e AGENT_SECRET ` : '';

  const command = `docker network create \\
--driver overlay \\
  portainer_agent_network

docker service create \\
  --name portainer_agent \\
  --network portainer_agent_network \\
  -p 9001:9001/tcp ${secret}\\
  --mode global \\
  --constraint 'node.platform.os == linux' \\
  --mount type=bind,src=//var/run/docker.sock,dst=/var/run/docker.sock \\
  --mount type=bind,src=//var/lib/docker/volumes,dst=/var/lib/docker/volumes \\
  portainer/agent:${agentVersion}
`;
  return agentSecretConfigured ? requireAgentSecret(command) : command;
}

export function winCommand(
  agentVersion: string,
  agentSecretConfigured: boolean
) {
  const secret = agentSecretConfigured ? `\\\n  -e AGENT_SECRET ` : '';

  const command = `docker network create \\
--driver overlay \\
  portainer_agent_network && \\
docker service create \\
  --name portainer_agent \\
  --network portainer_agent_network \\
  -p 9001:9001/tcp ${secret}\\
  --mode global \\
  --constraint 'node.platform.os == windows' \\
  --mount type=npipe,src=\\\\.\\pipe\\docker_engine,dst=\\\\.\\pipe\\docker_engine \\
  --mount type=bind,src=C:\\ProgramData\\docker\\volumes,dst=C:\\ProgramData\\docker\\volumes \\
  portainer/agent:${agentVersion}
`;
  return agentSecretConfigured ? requireAgentSecret(command, true) : command;
}
