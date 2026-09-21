import React from 'react';
import { Box, Text } from 'ink';
import type { Finding } from '../types.js';

const SEV_COLOR: Record<string, string> = {
  critical: 'red',
  high:     'redBright',
  medium:   'yellow',
  low:      'green',
  info:     'gray',
};

const SEV_LABEL: Record<string, string> = {
  critical: 'CRIT',
  high:     'HIGH',
  medium:   'MED ',
  low:      'LOW ',
  info:     'INFO',
};

const SEV_ORDER: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};

// Truncate & pad a string to a fixed column width
function col(s: string, w: number): string {
  if (s.length > w) return s.slice(0, w - 1) + '…';
  return s.padEnd(w);
}

interface Props {
  findings: Finding[];
  selected: Finding | null;
  height: number;
}

// Split diff text into before/after halves for side-by-side display
function splitDiff(diff: string, width: number): Array<[string, string]> {
  const lines = diff.split('\n').slice(0, 20);
  const half  = Math.floor((width - 3) / 2);
  return lines.map(line => {
    if (line.startsWith('-')) return [col(line, half), ''];
    if (line.startsWith('+')) return ['', col(line, half)];
    return [col(line, half), col(line, half)];
  });
}

export function FindingsPanel({ findings, selected, height }: Props) {
  const sorted = [...findings].sort(
    (a, b) => (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5),
  );

  const confirmed = findings.filter(f => f.status !== 'dismissed').length;
  const dismissed = findings.filter(f => f.status === 'dismissed').length;

  // Layout: table gets top portion, detail pane gets bottom if a finding is selected
  const detailHeight = selected ? Math.max(Math.floor(height * 0.45), 10) : 0;
  const tableHeight  = height - detailHeight - 3; // 3 = header + col-header

  return (
    <Box flexDirection="column" height={height}>

      {/* Panel header */}
      <Box paddingX={1} gap={1}>
        <Text bold color="cyanBright">{'FINDINGS'}</Text>
        <Text color="gray">{'─'.repeat(4)}</Text>
        <Text color="green">{confirmed}</Text>
        <Text dimColor>{' confirmed'}</Text>
        <Text color="gray">{'  '}</Text>
        <Text dimColor>{dismissed}</Text>
        <Text dimColor>{' dismissed'}</Text>
        <Text color="gray">{'  ─  '}</Text>
        <Text dimColor>{'↑↓ nav  d:dismiss  a:approve'}</Text>
      </Box>

      {/* Column headers */}
      <Box paddingX={1} borderStyle="single" borderBottom borderColor="gray">
        <Text bold dimColor color="gray">{'SEV  '}</Text>
        <Text bold dimColor color="gray">{'ST  '}</Text>
        <Text bold dimColor color="gray">{col('TITLE', 34)}</Text>
        <Text bold dimColor color="gray">{col('ENDPOINT', 30)}</Text>
        <Text bold dimColor color="gray">{'REV'}</Text>
      </Box>

      {/* Rows */}
      <Box flexDirection="column" height={tableHeight} overflow="hidden" paddingX={1}>
        {sorted.length === 0 && (
          <Box paddingY={1}>
            <Text dimColor>{'No findings yet.'}</Text>
          </Box>
        )}

        {sorted.map(f => {
          const isSelected  = f.id === selected?.id;
          const isDismissed = f.status === 'dismissed';
          const approved    = f.operator_reviewed;
          const statusIcon  = isDismissed ? '✕' : approved ? '✓' : '·';
          const statusColor = isDismissed ? 'gray' : approved ? 'green' : 'cyanBright';
          const sevColor    = SEV_COLOR[f.severity] ?? 'white';

          return (
            <Box key={f.id} paddingX={isSelected ? 0 : 0}>
              {/* Severity badge */}
              <Text
                color={sevColor}
                bold={isSelected}
                dimColor={isDismissed}
                inverse={isSelected}
              >
                {SEV_LABEL[f.severity] ?? '    '}{'  '}
              </Text>

              {/* Status icon */}
              <Text color={statusColor} dimColor={isDismissed} inverse={isSelected}>
                {statusIcon}{'   '}
              </Text>

              {/* Title */}
              <Text
                color={isSelected ? 'cyanBright' : 'white'}
                bold={isSelected}
                dimColor={isDismissed}
                inverse={isSelected}
              >
                {col(f.title, 34)}
              </Text>

              {/* Endpoint */}
              <Text dimColor={isDismissed || !isSelected} color="gray">
                {col(f.endpoint, 30)}
              </Text>

              {/* Reviewed */}
              <Text color={approved ? 'green' : 'gray'} dimColor={!approved}>
                {approved ? '●' : '○'}
              </Text>
            </Box>
          );
        })}
      </Box>

      {/* Detail pane */}
      {selected && (
        <Box
          flexDirection="column"
          borderStyle="single"
          borderColor="cyanBright"
          height={detailHeight}
          paddingX={1}
          overflow="hidden"
        >
          {/* Detail header */}
          <Box gap={2}>
            <Text bold color={SEV_COLOR[selected.severity] ?? 'white'}>
              {'[' + (SEV_LABEL[selected.severity] ?? '    ') + '] '}
            </Text>
            <Text bold color="cyanBright">{selected.title}</Text>
            <Text dimColor>{new Date(selected.created_at).toLocaleString()}</Text>
          </Box>

          {/* Meta row */}
          <Box gap={1} marginTop={0}>
            <Text dimColor color="gray">{'ENDPOINT  '}</Text>
            <Text color="yellow">{selected.endpoint}</Text>
            <Text color="gray">{'  │  '}</Text>
            <Text dimColor color="gray">{'VECTOR  '}</Text>
            <Text color="white">{selected.vector}</Text>
            {selected.operator_reviewed && (
              <>
                <Text color="gray">{'  │  '}</Text>
                <Text color="green">{'✓ APPROVED'}</Text>
              </>
            )}
          </Box>

          {/* Diff section */}
          <Box marginTop={0}>
            <Text dimColor color="gray">{'─'.repeat(8) + ' OBSERVABLE DIFFERENCE ' + '─'.repeat(8)}</Text>
          </Box>

          {/* Side-by-side diff */}
          <Box flexDirection="row" flexGrow={1} overflow="hidden">
            {/* Before column */}
            <Box flexDirection="column" flexGrow={1} overflow="hidden">
              <Text bold dimColor color="gray">{'BEFORE'}</Text>
              {selected.observable_difference.split('\n').filter(l => l.startsWith('-')).slice(0, 8).map((l, i) => (
                <Text key={i} color="red" wrap="truncate">{l.slice(0, 80)}</Text>
              ))}
            </Box>

            <Text color="gray">{' │ '}</Text>

            {/* After column */}
            <Box flexDirection="column" flexGrow={1} overflow="hidden">
              <Text bold dimColor color="gray">{'AFTER'}</Text>
              {selected.observable_difference.split('\n').filter(l => l.startsWith('+')).slice(0, 8).map((l, i) => (
                <Text key={i} color="green" wrap="truncate">{l.slice(0, 80)}</Text>
              ))}
            </Box>
          </Box>

          {/* Full diff fallback when no +/- lines */}
          {!selected.observable_difference.includes('\n') && (
            <Text wrap="wrap" color="white">
              {selected.observable_difference.slice(0, 300)}
            </Text>
          )}
        </Box>
      )}
    </Box>
  );
}
