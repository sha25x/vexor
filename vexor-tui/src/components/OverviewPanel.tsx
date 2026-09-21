import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

const PHASE_COLOR: Record<string, string> = {
  recon:   'cyanBright',
  exploit: 'yellow',
  report:  'green',
};

const AGENT_STATUS_COLOR: Record<string, string> = {
  running:   'yellow',
  idle:      'green',
  completed: 'green',
  failed:    'red',
};

const AGENT_ICON: Record<string, string> = {
  running:   '⬡',
  idle:      '◇',
  completed: '◆',
  failed:    '✕',
};

function KV({ label, value, vcolor = 'white' }: { label: string; value: string; vcolor?: string }) {
  return (
    <Box>
      <Text dimColor color="gray">{label.padEnd(14)}</Text>
      <Text color={vcolor}>{value}</Text>
    </Box>
  );
}

// A simple ASCII bar: filled/total, width
function Bar({ value, max, width = 16, color = 'cyanBright' }: {
  value: number; max: number; width?: number; color?: string;
}) {
  if (max <= 0) return <Text dimColor>{'—'}</Text>;
  const filled = Math.round((value / max) * width);
  const pct    = Math.round((value / max) * 100);
  const bar    = '█'.repeat(filled) + '░'.repeat(width - filled);
  return (
    <Box gap={1}>
      <Text color={pct > 80 ? 'red' : pct > 50 ? 'yellow' : color}>{bar}</Text>
      <Text dimColor>{`${value}/${max}`}</Text>
    </Box>
  );
}

function SectionHeader({ title }: { title: string }) {
  const line = '─'.repeat(Math.max(0, 22 - title.length));
  return (
    <Box marginBottom={0}>
      <Text bold color="cyanBright">{'┌─ '}</Text>
      <Text bold color="cyanBright">{title}</Text>
      <Text color="gray">{' ' + line}</Text>
    </Box>
  );
}

interface Props { state: StateEvent }

export function OverviewPanel({ state }: Props) {
  const b         = state.budget;
  const c         = state.cost;
  const confirmed = state.findings.filter(f => f.status !== 'dismissed').length;
  const passed    = state.tests.filter(t => t.status === 'pass').length;
  const failed    = state.tests.filter(t => t.status === 'fail').length;
  const running   = state.tests.filter(t => t.status === 'running').length;

  return (
    <Box flexDirection="row" paddingX={1} paddingY={0} gap={2}>

      {/* ── Left column: target + agents + summary ─────────────────────── */}
      <Box flexDirection="column" flexGrow={1}>

        <SectionHeader title="TARGET" />
        <Box flexDirection="column" paddingLeft={2} marginBottom={1}>
          <KV label="host"    value={state.target || '—'} vcolor="yellow" />
          <KV label="phase"   value={state.phase.toUpperCase()} vcolor={PHASE_COLOR[state.phase] ?? 'white'} />
          <KV label="session" value={state.session_title || '—'} />
          {state.scope.length > 0 && (
            <KV label="scope" value={state.scope.join(', ')} vcolor="gray" />
          )}
        </Box>

        <SectionHeader title="AGENTS" />
        <Box flexDirection="column" paddingLeft={2} marginBottom={1}>
          {state.agents.length === 0 && <Text dimColor>{'none'}</Text>}
          {state.agents.map(a => (
            <Box key={a.name} gap={1}>
              <Text color={AGENT_STATUS_COLOR[a.status] ?? 'gray'}>
                {AGENT_ICON[a.status] ?? '○'}
              </Text>
              <Text color="white">{a.name}</Text>
              <Text dimColor color="gray">{a.status.padEnd(9)}</Text>
              {a.findings > 0 && (
                <Text color="cyanBright">{'  ' + a.findings + 'f'}</Text>
              )}
            </Box>
          ))}
        </Box>

        <SectionHeader title="SUMMARY" />
        <Box flexDirection="column" paddingLeft={2} marginBottom={1}>
          <KV label="findings"  value={`${confirmed} confirmed`} vcolor="cyanBright" />
          <KV label="tests"     value={`${passed}✓  ${failed}✗  ${running}⬡  ${state.tests.length} total`} />
          <KV label="facts"     value={String(state.context?.facts_count ?? 0)} />
          <KV label="techniques" value={String(state.context?.techniques_tested ?? 0)} />
        </Box>

        {state.constitutions.length > 0 && (
          <>
            <SectionHeader title="CONSTITUTIONS" />
            <Box flexDirection="column" paddingLeft={2}>
              {state.constitutions.slice(0, 4).map((r, i) => (
                <Text key={i} dimColor color="gray">
                  {'─ '}{r.length > 58 ? r.slice(0, 57) + '…' : r}
                </Text>
              ))}
              {state.constitutions.length > 4 && (
                <Text dimColor>{`  +${state.constitutions.length - 4} more`}</Text>
              )}
            </Box>
          </>
        )}
      </Box>

      {/* ── Right column: budget + cost ──────────────────────────────────── */}
      <Box flexDirection="column" width={32}>

        <SectionHeader title="BUDGET" />
        <Box flexDirection="column" paddingLeft={2} marginBottom={1}>
          <Box>
            <Text dimColor color="gray">{'turns      '}</Text>
          </Box>
          <Box paddingLeft={2}>
            <Bar value={b.agent_turns} max={b.max_agent_turns} />
          </Box>
          <Box>
            <Text dimColor color="gray">{'requests   '}</Text>
          </Box>
          <Box paddingLeft={2}>
            <Bar value={b.http_requests} max={b.max_http_requests} color="yellow" />
          </Box>
          <Box>
            <Text dimColor color="gray">{'elapsed    '}</Text>
          </Box>
          <Box paddingLeft={2}>
            <Bar value={b.elapsed_seconds} max={b.max_duration_seconds} color="green" />
          </Box>
          <Box>
            <Text dimColor color="gray">{'subagents  '}</Text>
            <Text color="white">{`${b.active_subagents}/${b.max_parallel_tasks}`}</Text>
          </Box>
          {b.stop_reason && (
            <Box>
              <Text dimColor color="gray">{'stopped    '}</Text>
              <Text color="red">{b.stop_reason}</Text>
            </Box>
          )}
        </Box>

        <SectionHeader title="COST" />
        <Box flexDirection="column" paddingLeft={2} marginBottom={1}>
          <Box>
            <Text dimColor color="gray">{'total      '}</Text>
            <Text bold color="green">{`$${c.total_cost_usd.toFixed(4)}`}</Text>
          </Box>
          <Box>
            <Text dimColor color="gray">{'calls      '}</Text>
            <Text color="white">{String(c.call_count)}</Text>
          </Box>
          <Box>
            <Text dimColor color="gray">{'in tokens  '}</Text>
            <Text color="white">{c.total_input_tokens.toLocaleString()}</Text>
          </Box>
          <Box>
            <Text dimColor color="gray">{'out tokens '}</Text>
            <Text color="white">{c.total_output_tokens.toLocaleString()}</Text>
          </Box>
          <Box>
            <Text dimColor color="gray">{'cached     '}</Text>
            <Text color="cyanBright">{c.cache_read_tokens.toLocaleString()}</Text>
          </Box>
          <Box>
            <Text dimColor color="gray">{'model      '}</Text>
            <Text dimColor color="gray">{(c.model_id.split('.').pop() ?? '').slice(0, 20)}</Text>
          </Box>
        </Box>

      </Box>
    </Box>
  );
}
