import React from 'react';
import { Box, Text } from 'ink';
import type { TestCase } from '../types.js';

const STATUS_ICON: Record<string, { icon: string; color: string }> = {
  pass:    { icon: '✓', color: 'green'  },
  fail:    { icon: '✗', color: 'red'    },
  running: { icon: '⟳', color: 'yellow' },
  pending: { icon: '○', color: 'gray'   },
  skipped: { icon: '–', color: 'gray'   },
};

interface Props {
  tests: TestCase[];
  height: number;
}

export function TestsPanel({ tests, height }: Props) {
  const passed  = tests.filter(t => t.status === 'pass').length;
  const failed  = tests.filter(t => t.status === 'fail').length;
  const running = tests.filter(t => t.status === 'running').length;
  const pending = tests.length - passed - failed - running;

  const visible = [...tests].reverse().slice(0, height - 5);

  return (
    <Box flexDirection="column" height={height}>
      {/* Summary bar */}
      <Box paddingX={1} gap={2} borderStyle="single" borderBottom borderColor="gray">
        <Text bold color="cyan">TESTS</Text>
        <Text color="green">✓ {passed}</Text>
        <Text color="red">✗ {failed}</Text>
        <Text color="yellow">⟳ {running}</Text>
        <Text dimColor>○ {pending}</Text>
        <Text dimColor>({tests.length} total)</Text>
      </Box>

      {/* Table header */}
      <Box paddingX={1} gap={1}>
        <Text bold color="gray" dimColor>{'ST'}</Text>
        <Text bold color="gray" dimColor>{'TEST'.padEnd(44)}</Text>
        <Text bold color="gray" dimColor>CODE</Text>
      </Box>

      {/* Rows — newest first */}
      <Box flexDirection="column" paddingX={1} overflow="hidden">
        {tests.length === 0 && (
          <Text dimColor>No tests logged yet.</Text>
        )}
        {visible.map((t, i) => {
          const { icon, color } = STATUS_ICON[t.status] ?? { icon: '?', color: 'white' };
          return (
            <Box key={i} gap={1}>
              <Text color={color}>{icon}</Text>
              <Text color="white">{(t.name ?? '').slice(0, 44).padEnd(44)}</Text>
              <Text dimColor>{String(t.actual_status ?? t.result ?? '').slice(0, 6)}</Text>
            </Box>
          );
        })}
      </Box>
    </Box>
  );
}
