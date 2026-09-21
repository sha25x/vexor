import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

interface Props {
  state: StateEvent;
  height: number;
}

function SectionHeader({ title }: { title: string }) {
  return (
    <Box>
      <Text bold color="cyanBright">{'┌─ '}</Text>
      <Text bold color="cyanBright">{title}</Text>
      <Text color="gray">{' ' + '─'.repeat(Math.max(0, 20 - title.length))}</Text>
    </Box>
  );
}

export function ContextPanel({ state, height }: Props) {
  const ctx     = state.context;
  // Reserve 4 rows for headers/stats, split remainder between completed tasks and constitutions
  const halfVis = Math.max(Math.floor((height - 8) / 2), 3);

  return (
    <Box flexDirection="column" height={height} paddingX={1}>

      {/* Stats bar */}
      <Box gap={1} marginBottom={1}>
        <Text bold color="cyanBright">{'CONTEXT'}</Text>
        <Text color="gray">{'─'.repeat(4)}</Text>
        <Text dimColor color="gray">{'facts '}</Text>
        <Text color="cyanBright">{String(ctx.facts_count)}</Text>
        <Text color="gray">{'  '}</Text>
        <Text dimColor color="gray">{'techniques '}</Text>
        <Text color="white">{String(ctx.techniques_tested)}</Text>
        <Text color="gray">{'  '}</Text>
        <Text dimColor color="gray">{'failed '}</Text>
        <Text color={ctx.failed_approaches > 0 ? 'yellow' : 'gray'}>{String(ctx.failed_approaches)}</Text>
      </Box>

      {/* Completed tasks */}
      <SectionHeader title="COMPLETED TASKS" />
      <Box flexDirection="column" paddingLeft={2} marginBottom={1} height={halfVis} overflow="hidden">
        {ctx.completed_tasks.length === 0
          ? <Text dimColor>{'none yet'}</Text>
          : ctx.completed_tasks.slice(-halfVis).map((t, i) => (
            <Box key={i}>
              <Text color="green">{'◆ '}</Text>
              <Text dimColor>{t.length > 68 ? t.slice(0, 67) + '…' : t}</Text>
            </Box>
          ))
        }
      </Box>

      {/* Constitutions */}
      {state.constitutions.length > 0 && (
        <>
          <SectionHeader title="ATTACK CONSTITUTIONS" />
          <Box flexDirection="column" paddingLeft={2} height={halfVis} overflow="hidden">
            {state.constitutions.slice(0, halfVis).map((r, i) => (
              <Box key={i}>
                <Text color="cyanBright" dimColor>{'─ '}</Text>
                <Text dimColor color="gray">{r.length > 66 ? r.slice(0, 65) + '…' : r}</Text>
              </Box>
            ))}
            {state.constitutions.length > halfVis && (
              <Text dimColor>{`  +${state.constitutions.length - halfVis} more`}</Text>
            )}
          </Box>
        </>
      )}

      {/* Failed approaches */}
      {ctx.failed_approaches > 0 && (
        <Box marginTop={1}>
          <Text dimColor color="gray">{'failed approaches  '}</Text>
          <Text color="yellow">{String(ctx.failed_approaches)}</Text>
        </Box>
      )}
    </Box>
  );
}
