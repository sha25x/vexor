import React, { useState, useMemo, useCallback } from 'react';
import { Box, Text, useInput, useStdout } from 'ink';
import { TextInput } from '@inkjs/ui';

import { StatusBar }     from './components/StatusBar.js';
import { LogPanel }      from './components/LogPanel.js';
import { OverviewPanel } from './components/OverviewPanel.js';
import { FindingsPanel } from './components/FindingsPanel.js';
import { TestsPanel }    from './components/TestsPanel.js';
import { ContextPanel }  from './components/ContextPanel.js';

import type { AppState, ActiveTab, Finding, LogEvent, StateEvent } from './types.js';

interface Props {
  appState: AppState;
  onCommand: (cmd: string) => void;
  onQuit: () => void;
}

const TABS: ActiveTab[] = ['overview', 'findings', 'tests', 'context'];
const TAB_LABEL: Record<ActiveTab, string> = {
  overview: 'OVERVIEW',
  findings: 'FINDINGS',
  tests:    'TESTS',
  context:  'CONTEXT',
};

function getActionLine(logs: LogEvent[]): string {
  for (let i = logs.length - 1; i >= 0; i--) {
    const plain = logs[i]!.segments.map(s => s.text).join('');
    if (plain.includes('[tool]') || plain.includes('Iteration') || plain.includes('Vuln added')) {
      return plain.trim().slice(0, 100);
    }
  }
  return '';
}

export function App({ appState, onCommand, onQuit }: Props) {
  const { stdout } = useStdout();
  const termWidth  = stdout?.columns ?? 220;
  const termHeight = stdout?.rows    ?? 50;

  const [activeTab,       setActiveTab]       = useState<ActiveTab>('overview');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [inputKey,        setInputKey]        = useState(0);
  const [logScroll,       setLogScroll]       = useState(0); // lines scrolled up from tail

  const { state, logs, connected } = appState;
  const actionLine = useMemo(() => getActionLine(logs), [logs]);

  // Auto-follow tail when new logs arrive and user hasn't scrolled up
  const prevLogLen = React.useRef(logs.length);
  React.useEffect(() => {
    if (logs.length !== prevLogLen.current) {
      prevLogLen.current = logs.length;
      // If already at tail (offset=0) stay there — nothing to do.
      // Don't auto-reset if user has scrolled up (let them read).
    }
  }, [logs.length]);

  useInput((input, key) => {
    const pageSize = Math.max(bodyHeight - 4, 4);
    const maxScroll = Math.max(logs.length - pageSize, 0);

    // Log scrolling — arrow keys when NOT in findings tab navigation
    if (activeTab !== 'findings') {
      if (key.upArrow) {
        setLogScroll(s => Math.min(s + 1, maxScroll));
        return;
      }
      if (key.downArrow) {
        setLogScroll(s => Math.max(s - 1, 0));
        return;
      }
    }
    if (key.pageUp) {
      setLogScroll(s => Math.min(s + Math.floor(pageSize / 2), maxScroll));
      return;
    }
    if (key.pageDown) {
      setLogScroll(s => Math.max(s - Math.floor(pageSize / 2), 0));
      return;
    }
    // End key = jump to tail
    if (key.return === false && input === 'G') {
      setLogScroll(0);
      return;
    }

    if (key.tab) {
      const idx = TABS.indexOf(activeTab);
      setActiveTab(TABS[(idx + 1) % TABS.length]!);
    }
    if (input === '1') setActiveTab('overview');
    if (input === '2') setActiveTab('findings');
    if (input === '3') setActiveTab('tests');
    if (input === '4') setActiveTab('context');
    if (input === 'q' || input === 'Q') onQuit();

    if (input === 'd' && selectedFinding) {
      onCommand(`/dismiss ${selectedFinding.id} false-positive`);
      setSelectedFinding(null);
    }
    if (input === 'a' && selectedFinding) {
      onCommand(`/approve ${selectedFinding.id}`);
    }

    // ↑↓ navigate findings list (only in findings tab)
    if (activeTab === 'findings' && state?.findings) {
      const sorted = [...state.findings].sort((a, b) =>
        (['critical','high','medium','low','info'].indexOf(a.severity)) -
        (['critical','high','medium','low','info'].indexOf(b.severity))
      );
      const idx = sorted.findIndex(f => f.id === selectedFinding?.id);
      if (key.upArrow   && idx > 0)                 setSelectedFinding(sorted[idx - 1]!);
      if (key.downArrow && idx < sorted.length - 1) setSelectedFinding(sorted[idx + 1]!);
    }
  });

  const handleSubmit = useCallback((value: string) => {
    const cmd = value.trim();
    if (cmd) onCommand(cmd);
    setInputKey(k => k + 1);
    setLogScroll(0); // jump to tail when user sends a command
  }, [onCommand]);

  const logWidth    = Math.floor(termWidth * 0.55);
  const detailWidth = termWidth - logWidth;
  const bodyHeight  = termHeight - 4;
  const panelHeight = bodyHeight;

  return (
    <Box flexDirection="column" width={termWidth} height={termHeight}>

      <StatusBar state={state} connected={connected} />

      <Box flexDirection="row" flexGrow={1} height={bodyHeight}>

        <Box width={logWidth}>
          <LogPanel
            logs={logs}
            height={panelHeight}
            actionLine={actionLine}
            running={state?.running ?? false}
            scrollOffset={logScroll}
          />
        </Box>

        <Box flexDirection="column" width={detailWidth} borderStyle="single" borderColor="gray">
          <Box paddingX={1} gap={1}>
            {TABS.map((t, i) => {
              const active = t === activeTab;
              const count = t === 'findings'
                ? state?.findings.filter(f => f.status !== 'dismissed').length
                : t === 'tests' ? state?.tests.length : undefined;
              return (
                <Text key={t} bold={active} color={active ? 'cyan' : 'gray'} underline={active}>
                  {i + 1}:{TAB_LABEL[t]}{count != null ? `(${count})` : ''}{'  '}
                </Text>
              );
            })}
          </Box>

          <Box flexGrow={1} overflow="hidden">
            {!state && (
              <Box paddingX={2} paddingY={1}>
                <Text dimColor>Waiting for Vexor…</Text>
              </Box>
            )}
            {state && activeTab === 'overview'  && <OverviewPanel state={state} />}
            {state && activeTab === 'findings'  && (
              <FindingsPanel
                findings={state.findings}
                selected={selectedFinding}
                height={panelHeight - 2}
              />
            )}
            {state && activeTab === 'tests'     && <TestsPanel tests={state.tests} height={panelHeight - 2} />}
            {state && activeTab === 'context'   && <ContextPanel state={state} height={panelHeight - 2} />}
          </Box>
        </Box>
      </Box>

      <Box
        borderStyle="single"
        borderColor={state?.running ? 'yellow' : 'cyan'}
        paddingX={1}
        height={3}
      >
        <Text color={state?.running ? 'yellow' : 'cyan'}>{'› '}</Text>
        <TextInput
          key={inputKey}
          placeholder={
            state?.running
              ? 'Agent running — type to steer…'
              : 'Target, command, or message — /help for reference'
          }
          onSubmit={handleSubmit}
        />
      </Box>

    </Box>
  );
}
