import React from 'react';
import { Box, Text } from 'ink';
import type { Finding } from '../types.js';

const SEV_COLOR: Record<string, string> = {
  critical: 'red',
  high:     'red',
  medium:   'yellow',
  low:      'green',
  info:     'gray',
};

const SEV_ICON: Record<string, string> = {
  critical: '●CRIT',
  high:     '●HIGH',
  medium:   '●MED ',
  low:      '●LOW ',
  info:     '○INFO',
};

const SEV_ORDER: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};

interface Props {
  findings: Finding[];
  selected: Finding | null;
  height: number;
}

export function FindingsPanel({ findings, selected, height }: Props) {
  const sorted = [...findings].sort(
    (a, b) => (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5),
  );

  const tableHeight = selected ? Math.floor(height * 0.45) : height - 3;
  const detailHeight = selected ? Math.floor(height * 0.55) - 3 : 0;

  const confirmed = findings.filter(f => f.status !== 'dismissed').length;
  const dismissed = findings.filter(f => f.status === 'dismissed').length;

  return (
    <Box flexDirection="column" height={height}>
      {/* Header */}
      <Box paddingX={1} gap={2}>
        <Text bold color="cyan">FINDINGS</Text>
        <Text color="green">{confirmed} confirmed</Text>
        <Text dimColor>{dismissed} dismissed</Text>
        <Text dimColor>  ↑↓ navigate  enter: detail  d: dismiss  a: approve</Text>
      </Box>

      {/* Table */}
      <Box flexDirection="column" height={tableHeight} overflow="hidden" paddingX={1}>
        {/* Column headers */}
        <Box gap={1} borderStyle="single" borderBottom borderColor="gray">
          <Text bold color="gray" dimColor>{'SEV  '}</Text>
          <Text bold color="gray" dimColor>{'TITLE'.padEnd(32)}</Text>
          <Text bold color="gray" dimColor>{'ENDPOINT'.padEnd(28)}</Text>
          <Text bold color="gray" dimColor>STATUS</Text>
        </Box>

        {sorted.length === 0 && (
          <Text dimColor>No findings yet.</Text>
        )}

        {sorted.map(f => {
          const isSelected = f.id === selected?.id;
          const isDismissed = f.status === 'dismissed';
          const approved   = f.operator_reviewed;
          const statusText = isDismissed ? 'dismissed' : approved ? 'approved' : 'confirmed';
          const statusColor = isDismissed ? 'gray' : approved ? 'green' : 'cyan';

          return (
            <Box key={f.id} gap={1}>
              <Text color={SEV_COLOR[f.severity]} dimColor={isDismissed} inverse={isSelected}>
                {SEV_ICON[f.severity] ?? '●    '}
              </Text>
              <Text color={isSelected ? 'cyan' : 'white'} dimColor={isDismissed} inverse={isSelected}>
                {f.title.slice(0, 32).padEnd(32)}
              </Text>
              <Text dimColor={isDismissed} color="gray">
                {f.endpoint.slice(0, 28).padEnd(28)}
              </Text>
              <Text color={statusColor} dimColor={isDismissed}>
                {statusText}{approved ? ' ✓' : ''}
              </Text>
            </Box>
          );
        })}
      </Box>

      {/* Detail panel */}
      {selected && (
        <Box
          flexDirection="column"
          borderStyle="single"
          borderColor="cyan"
          height={detailHeight}
          paddingX={1}
          overflow="hidden"
        >
          <Box gap={2}>
            <Text bold color={SEV_COLOR[selected.severity]}>
              {SEV_ICON[selected.severity]} {selected.title}
            </Text>
            <Text dimColor>{new Date(selected.created_at).toLocaleString()}</Text>
          </Box>
          <Box gap={2} marginTop={0}>
            <Text dimColor>endpoint</Text>
            <Text color="yellow">{selected.endpoint}</Text>
            <Text dimColor>vector</Text>
            <Text>{selected.vector}</Text>
          </Box>
          <Box flexDirection="column" marginTop={0}>
            <Text dimColor>DIFF:</Text>
            <Text wrap="wrap" color="white">
              {selected.observable_difference.slice(0, 400)}
            </Text>
          </Box>
          {selected.operator_reviewed && (
            <Text color="green">✓ Operator approved</Text>
          )}
        </Box>
      )}
    </Box>
  );
}
