import React, { useMemo } from 'react';
import { Box, Text } from 'ink';
import type { LogEvent, LogSegment } from '../types.js';

const STYLE_COLOR: Record<string, string> = {
  red:     'red',
  green:   'green',
  yellow:  'yellow',
  cyan:    'cyanBright',
  magenta: 'magenta',
  blue:    'blueBright',
  bold:    'white',
  dim:     'gray',
  gray:    'gray',
  white:   'white',
};

// Detect if a log line is a tool call (highlighted differently)
function isToolLine(evt: LogEvent): boolean {
  const text = evt.segments.map(s => s.text).join('');
  return text.includes('[tool]') || text.includes('tool_use') || text.includes('► ') ||
    evt.segments.some(s => s.style === 'cyan' || s.style === 'magenta');
}

// Detect if it's a user-echoed command
function isCommandLine(evt: LogEvent): boolean {
  return evt.segments.some(s => s.style === 'bold' && s.text.startsWith('› '));
}

function Segment({ seg }: { seg: LogSegment }) {
  const color    = seg.style ? (STYLE_COLOR[seg.style] ?? undefined) : undefined;
  const bold     = seg.style === 'bold';
  const dimColor = seg.style === 'dim' || seg.style === 'gray';
  return (
    <Text color={color} bold={bold} dimColor={dimColor}>
      {seg.text}
    </Text>
  );
}

// Format HH:MM:SS from ISO string
function fmtTime(ts: string): string {
  try {
    return ts.slice(11, 19); // "HH:MM:SS" from ISO
  } catch {
    return '        ';
  }
}

interface Props {
  logs: LogEvent[];
  height: number;
  actionLine: string;
  running: boolean;
  /** Lines scrolled up from bottom. 0 = follow tail. */
  scrollOffset: number;
}

export function LogPanel({ logs, height, actionLine, running, scrollOffset }: Props) {
  // Reserve: 1 header row + 1 col-header row + 2 borders + 1 action bar = 5
  const pageSize = Math.max(height - 5, 4);

  const visible = useMemo(() => {
    if (scrollOffset <= 0) return logs.slice(-pageSize);
    const end   = Math.max(logs.length - scrollOffset, pageSize);
    const start = Math.max(end - pageSize, 0);
    return logs.slice(start, end);
  }, [logs, pageSize, scrollOffset]);

  const atTail    = scrollOffset <= 0;
  const maxScroll = Math.max(logs.length - pageSize, 0);

  return (
    <Box
      flexDirection="column"
      borderStyle="single"
      borderColor={running ? 'yellow' : 'gray'}
      height={height}
      flexGrow={1}
    >
      {/* Header row */}
      <Box paddingX={1} gap={1}>
        <Text bold color="cyanBright">{'EXECUTION LOG'}</Text>
        <Text color="gray">{'─'.repeat(6)}</Text>
        {running
          ? <Text color="yellow">{'⬡ RUNNING'}</Text>
          : <Text dimColor color="gray">{'◇ IDLE'}</Text>
        }
        <Text color="gray">{'─'.repeat(4)}</Text>
        {!atTail
          ? <Text color="cyanBright" dimColor>{`↑ +${scrollOffset}  ↓ to tail`}</Text>
          : <Text dimColor color="gray">{'↑↓ PgUp/PgDn  TAIL'}</Text>
        }
      </Box>

      {/* Column header */}
      <Box paddingX={1}>
        <Text dimColor color="gray">{'TIME     '}</Text>
        <Text dimColor color="gray">{'T '}</Text>
        <Text dimColor color="gray">{'MESSAGE'}</Text>
      </Box>

      {/* Log lines */}
      <Box flexDirection="column" flexGrow={1} paddingX={1} overflow="hidden">
        {visible.map((evt, i) => {
          const isTool    = isToolLine(evt);
          const isCmd     = isCommandLine(evt);
          const rowBorder = isTool ? '►' : isCmd ? '›' : '·';
          const rowColor  = isTool ? 'cyanBright' : isCmd ? 'yellow' : 'gray';
          return (
            <Box key={i}>
              <Text dimColor color="gray">{fmtTime(evt.ts)}{' '}</Text>
              <Text color={rowColor}>{rowBorder}{' '}</Text>
              {evt.segments.map((seg, j) => (
                <Segment key={j} seg={seg} />
              ))}
            </Box>
          );
        })}
      </Box>

      {/* Action ticker — shown at tail */}
      <Box paddingX={1} borderStyle="single" borderTop borderColor={running ? 'yellow' : 'gray'}>
        {atTail && actionLine
          ? <Text dimColor>{actionLine.slice(0, 120)}</Text>
          : <Text dimColor color="gray">{`${logs.length} lines  scroll: ${scrollOffset}/${maxScroll}`}</Text>
        }
      </Box>
    </Box>
  );
}
