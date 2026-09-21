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
  const color    = seg.style ? STYLE_COLOR[seg.style] : undefined;
  const bold     = seg.style === 'bold';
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
  /** Lines scrolled up from the bottom. 0 = follow tail. */
  scrollOffset: number;
}

export function LogPanel({ logs, height, actionLine, running, scrollOffset }: Props) {
  // Reserve: 1 header + 1 action bar + 2 borders = 4
  const pageSize = Math.max(height - 4, 4);

  const visible = useMemo(() => {
    if (scrollOffset <= 0) {
      // Tail mode — show last pageSize lines
      return logs.slice(-pageSize);
    }
    // Scrolled up — window ends `scrollOffset` lines before the tail
    const end   = Math.max(logs.length - scrollOffset, pageSize);
    const start = Math.max(end - pageSize, 0);
    return logs.slice(start, end);
  }, [logs, pageSize, scrollOffset]);

  const atTail   = scrollOffset <= 0;
  const maxScroll = Math.max(logs.length - pageSize, 0);

  return (
    <Box
      flexDirection="column"
      borderStyle="single"
      borderColor={running ? 'yellow' : 'gray'}
      height={height}
      flexGrow={1}
    >
      {/* Header */}
      <Box paddingX={1} gap={2}>
        <Text bold color="gray">EXECUTION LOG</Text>
        {running && <Text color="yellow">⟳ running</Text>}
        {!atTail && (
          <Text color="cyan" dimColor>
            ↑{scrollOffset}/{maxScroll}  ↓ to follow
          </Text>
        )}
        {atTail && <Text dimColor color="gray">↑/↓ scroll  PgUp/PgDn</Text>}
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

      {/* Action ticker — only shown when following tail */}
      {atTail && actionLine ? (
        <Box paddingX={1} borderStyle="single" borderTop borderColor="gray">
          <Text dimColor>{actionLine.slice(0, 120)}</Text>
        </Box>
      ) : null}
    </Box>
  );
}
