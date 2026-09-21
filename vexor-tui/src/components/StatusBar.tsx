import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

interface Props {
  state: StateEvent | null;
  connected: boolean;
}

const PHASE_COLOR: Record<string, string> = {
  recon:   'cyan',
  exploit: 'yellow',
  report:  'green',
};

export function StatusBar({ state, connected }: Props) {
  const phaseColor = PHASE_COLOR[state?.phase ?? 'recon'] ?? 'white';

  return (
    <Box
      borderStyle="single"
      borderColor="gray"
      paddingX={1}
      flexDirection="row"
      justifyContent="space-between"
    >
      {/* Left */}
      <Box gap={2}>
        <Text bold color="cyan">VEXOR</Text>

        {connected ? (
          <Text color="green">● LIVE</Text>
        ) : (
          <Text color="yellow">○ CONNECTING</Text>
        )}

        {state?.target ? (
          <Text color="yellow">{state.target}</Text>
        ) : (
          <Text color="gray">no target</Text>
        )}

        <Text color={phaseColor}>{(state?.phase ?? 'recon').toUpperCase()}</Text>

        {state?.running && (
          <Text color="yellow">⟳ RUNNING</Text>
        )}
      </Box>

      {/* Right */}
      <Box gap={2}>
        {state?.cost && (
          <Text color="gray">${state.cost.total_cost_usd.toFixed(4)}</Text>
        )}
        {state?.findings && (
          <Text color="cyan">
            {state.findings.filter(f => f.status !== 'dismissed').length}f
          </Text>
        )}
        <Text color="gray" dimColor>
          q:quit  tab:switch  enter:send  /:command
        </Text>
      </Box>
    </Box>
  );
}
