import React from 'react';
import { Box, Text } from 'ink';
import type { TestCase } from '../types.js';

const STATUS: Record<string, { icon: string; color: string; label: string }> = {
  pass:    { icon: '◆', color: 'green',  label: 'PASS' },
  fail:    { icon: '✕', color: 'red',    label: 'FAIL' },
  running: { icon: '⬡', color: 'yellow', label: 'RUN ' },
  pending: { icon: '◇', color: 'gray',   label: 'PEND' },
  skipped: { icon: '─', color: 'gray',   label: 'SKIP' },
};

function col(s: string, w: number): string {
  if (s.length > w) return s.slice(0, w - 1) + '…';
  return s.padEnd(w);
}

interface Props {
  tests: TestCase[];
  height: number;
}

export function TestsPanel({ tests, height }: Props) {
  const passed  = tests.filter(t => t.status === 'pass').length;
  const failed  = tests.filter(t => t.status === 'fail').length;
  const running = tests.filter(t => t.status === 'running').length;
  const pending = tests.length - passed - failed - running;

  // Show newest first, leave room for header (3 rows) + col header (1 row) + summary (1 row)
  const pageSize = Math.max(height - 5, 4);
  const visible  = [...tests].reverse().slice(0, pageSize);

  return (
    <Box flexDirection="column" height={height}>

      {/* Summary row */}
      <Box paddingX={1} gap={1}>
        <Text bold color="cyanBright">{'TESTS'}</Text>
        <Text color="gray">{'─'.repeat(4)}</Text>
        <Text color="green">{'◆ ' + passed}</Text>
        <Text color="gray">{'  '}</Text>
        <Text color="red">{'✕ ' + failed}</Text>
        <Text color="gray">{'  '}</Text>
        <Text color="yellow">{'⬡ ' + running}</Text>
        <Text color="gray">{'  '}</Text>
        <Text dimColor>{'◇ ' + pending}</Text>
        <Text color="gray">{'  ─  '}</Text>
        <Text dimColor>{tests.length + ' total'}</Text>
      </Box>

      {/* Column headers */}
      <Box paddingX={1} borderStyle="single" borderBottom borderColor="gray">
        <Text bold dimColor color="gray">{'ST    '}</Text>
        <Text bold dimColor color="gray">{col('TEST NAME', 46)}</Text>
        <Text bold dimColor color="gray">{'CODE'}</Text>
      </Box>

      {/* Test rows — newest first */}
      <Box flexDirection="column" paddingX={1} overflow="hidden">
        {tests.length === 0 && (
          <Box paddingY={1}>
            <Text dimColor>{'No tests logged yet.'}</Text>
          </Box>
        )}
        {visible.map((t, i) => {
          const s = STATUS[t.status] ?? { icon: '?', color: 'white', label: '????' };
          const isFail = t.status === 'fail';
          return (
            <Box key={i}>
              <Text color={s.color}>{s.icon + ' ' + s.label + '  '}</Text>
              <Text
                color={isFail ? 'redBright' : 'white'}
                bold={isFail}
              >
                {col(t.name ?? '', 46)}
              </Text>
              <Text dimColor color="gray">
                {String(t.actual_status ?? t.result ?? '').slice(0, 6)}
              </Text>
            </Box>
          );
        })}
      </Box>
    </Box>
  );
}
