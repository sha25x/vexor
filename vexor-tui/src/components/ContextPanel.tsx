import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

interface Props {
  state: StateEvent;
  height: number;
}

export function ContextPanel({ state, height }: Props) {
  const ctx = state.context;
  const visible = height - 6;

  return (
    <Box flexDirection="column" height={height} paddingX={1}>
      <Box gap={2} marginBottom={1}>
        <Text bold color="cyan">CONTEXT</Text>
        <Text dimColor>{ctx.facts_count} facts</Text>
        <Text dimColor>{ctx.techniques_tested} techniques</Text>
        <Text dimColor>{ctx.failed_approaches} failed approaches</Text>
      </Box>

      {/* Completed tasks */}
      <Text bold color="gray">── COMPLETED TASKS</Text>
      <Box flexDirection="column" paddingLeft={1} marginBottom={1}>
        {ctx.completed_tasks.length === 0 && <Text dimColor>none yet</Text>}
        {ctx.completed_tasks.slice(-Math.floor(visible / 2)).map((t, i) => (
          <Text key={i} dimColor>✓ {t.slice(0, 70)}</Text>
        ))}
      </Box>

      {/* Constitutions */}
      {state.constitutions.length > 0 && (
        <>
          <Text bold color="gray">── ATTACK CONSTITUTIONS</Text>
          <Box flexDirection="column" paddingLeft={1}>
            {state.constitutions.slice(0, Math.floor(visible / 2)).map((r, i) => (
              <Text key={i} dimColor color="cyan">— {r.slice(0, 68)}</Text>
            ))}
          </Box>
        </>
      )}
    </Box>
  );
}
