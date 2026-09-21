import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

interface Props {
  state: StateEvent | null;
  connected: boolean;
}

// Pill-style phase indicator
const PHASE_COLOR: Record<string, string> = {
  recon:   'cyanBright',
  exploit: 'yellow',
  report:  'green',
};

function AgentDots({ agents }: { agents: StateEvent['agents'] }) {
  if (!agents.length) return null;
  return (
    <>
      {agents.map(a => {
        const color =
          a.status === 'running'   ? 'yellow' :
          a.status === 'completed' ? 'green'  :
          a.status === 'failed'    ? 'red'    : 'gray';
        return (
          <Text key={a.name} color={color}>{'●'}</Text>
        );
      })}
    </>
  );
}

export function StatusBar({ state, connected }: Props) {
  const phase      = state?.phase ?? 'recon';
  const phaseColor = PHASE_COLOR[phase] ?? 'white';
  const running    = state?.running ?? false;
  const cost       = state?.cost?.total_cost_usd ?? 0;
  const findings   = state?.findings.filter(f => f.status !== 'dismissed').length ?? 0;
  const turns      = state?.budget ? `${state.budget.agent_turns}/${state.budget.max_agent_turns}` : '—';
  const reqs       = state?.budget ? `${state.budget.http_requests}/${state.budget.max_http_requests}` : '—';

  return (
    <Box
      borderStyle="single"
      borderColor="cyanBright"
      paddingX={1}
      height={3}
    >
      {/* Wordmark */}
      <Text bold color="cyanBright">{'VEXOR'}</Text>
      <Text color="gray">{'  │  '}</Text>

      {/* Connection */}
      {connected
        ? <Text color="green">{'●'}</Text>
        : <Text color="yellow">{'○'}</Text>
      }
      <Text color="gray">{' '}</Text>
      {connected
        ? <Text color="green">{'LIVE'}</Text>
        : <Text color="yellow">{'CONN'}</Text>
      }
      <Text color="gray">{'  │  '}</Text>

      {/* Target */}
      <Text dimColor color="gray">{'TGT '}</Text>
      {state?.target
        ? <Text bold color="yellow">{state.target}</Text>
        : <Text dimColor>{'—'}</Text>
      }
      <Text color="gray">{'  │  '}</Text>

      {/* Phase pill */}
      <Text dimColor color="gray">{'PHASE '}</Text>
      <Text bold color={phaseColor} inverse>{` ${phase.toUpperCase()} `}</Text>
      <Text color="gray">{'  │  '}</Text>

      {/* Running status */}
      {running
        ? <Text color="yellow">{'⬡ RUN'}</Text>
        : <Text color="green">{'◇ IDLE'}</Text>
      }
      <Text color="gray">{'  │  '}</Text>

      {/* Agents */}
      <Text dimColor color="gray">{'AGENTS '}</Text>
      {state?.agents.length
        ? <AgentDots agents={state.agents} />
        : <Text dimColor>{'—'}</Text>
      }
      <Text color="gray">{'  │  '}</Text>

      {/* Budget */}
      <Text dimColor color="gray">{'T '}</Text>
      <Text color="white">{turns}</Text>
      <Text color="gray">{'  '}</Text>
      <Text dimColor color="gray">{'R '}</Text>
      <Text color="white">{reqs}</Text>
      <Text color="gray">{'  │  '}</Text>

      {/* Findings */}
      <Text dimColor color="gray">{'F '}</Text>
      <Text color={findings > 0 ? 'cyanBright' : 'gray'}>{String(findings)}</Text>
      <Text color="gray">{'  │  '}</Text>

      {/* Cost */}
      <Text dimColor color="gray">{'$ '}</Text>
      <Text color="green">{cost.toFixed(4)}</Text>
    </Box>
  );
}
