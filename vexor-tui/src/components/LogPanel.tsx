import React, { useMemo } from 'react';
import { Box, Text } from 'ink';
import type { LogEvent, LogSegment } from '../types.js';

const STYLE_COLOR: Record<string, string> = {
  red:     'red',
  green:   'green',
  yellow:  'yellow',
  cyan:    'cyan',
  magenta: 'magenta',
  blue:    'blueBright',
  bold:    'white',
  dim:     'gray',
  gray:    'gray',
  white:   'white',
};

function Segment({ seg }: { seg: LogSegment }) {
  const color = seg.style ? STYLE_COLOR[seg.style] : undefined;
  const bold  = seg.style === 'bold';
  const dimColor = seg.style === 'dim' || seg.style === 'gray';
  return (
    <Text color={color} bold={bold} dimColor={dimColor}>
      {seg.text}
    </Text>
  );
}

interface Props {
  logs: LogEvent[];
  height: number;
  actionLine: string;
  running: boolean;
}

export function LogPanel({ logs, height, actionLine, running }: Props) {
  // Show last `height - 4` lines (borders + action bar + header)
  const visible = useMemo(
    () => logs.slice(-(Math.max(height - 4, 4))),
    [logs, height],
  );

  return (
    <Box
      flexDirection="column"
      borderStyle="single"
      borderColor={running ? 'yellow' : 'gray'}
      height={height}
      flexGrow={1}
    >
      {/* Header */}
      <Box paddingX={1}>
        <Text bold color="gray">EXECUTION LOG</Text>
        {running && <Text color="yellow">  ⟳ agent running</Text>}
      </Box>

      {/* Log lines */}
      <Box flexDirection="column" flexGrow={1} paddingX={1} overflow="hidden">
        {visible.map((evt, i) => (
          <Box key={i} flexWrap="wrap">
            {evt.segments.map((seg, j) => (
              <Segment key={j} seg={seg} />
            ))}
          </Box>
        ))}
      </Box>

      {/* Action ticker */}
      {actionLine ? (
        <Box paddingX={1} borderStyle="single" borderTop borderColor="gray">
          <Text dimColor>{actionLine.slice(0, 120)}</Text>
        </Box>
      ) : null}
    </Box>
  );
}
