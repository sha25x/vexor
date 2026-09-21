import React from 'react';
import { Box, Text } from 'ink';
import type { StateEvent } from '../types.js';

function Row({ label, value, valueColor = 'white' }: { label: string; value: string; valueColor?: string }) {
  return (
    <Box>
      <Text color="gray" dimColor>{label.padEnd(12)}</Text>
      <Text color={valueColor}>{value}</Text>
    </Box>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Box flexDirection="column" marginBottom={1}>
      <Text bold color="cyan">─ {title} {'─'.repeat(Math.max(0, 20 - title.length))}</Text>
      <Box flexDirection="column" paddingLeft={1}>{children}</Box>
    </Box>
  );
}

interface Props { state: StateEvent }

export function OverviewPanel({ state }: Props) {
  const b = state.budget;
  const c = state.cost;
  const confirmed = state.findings.filter(f => f.status !== 'dismissed').length;
  const passed    = state.tests.filter(t => t.status === 'pass').length;
  const failed    = state.tests.filter(t => t.status === 'fail').length;

  return (
    <Box flexDirection="column" paddingX={1} paddingY={0}>

      <Section title="TARGET">
        <Row label="host"    value={state.target || '—'} valueColor="yellow" />
        <Row label="phase"   value={state.phase.toUpperCase()} valueColor={
          state.phase === 'exploit' ? 'yellow' : state.phase === 'report' ? 'green' : 'cyan'
        } />
        <Row label="session" value={state.session_title || '—'} />
        {state.scope.length > 0 && (
          <Row label="scope" value={state.scope.join(', ')} valueColor="gray" />
        )}
      </Section>

      <Section title="AGENTS">
        {state.agents.map(a => (
          <Box key={a.name} gap={1}>
            <Text color={a.status === 'running' ? 'yellow' : 'gray'}>
              {a.status === 'running' ? '⟳' : a.status === 'completed' ? '✓' : '○'}
            </Text>
            <Text>{a.name}</Text>
            <Text dimColor color="gray">{a.status}</Text>
            {a.findings > 0 && <Text color="green">  {a.findings}f</Text>}
          </Box>
        ))}
      </Section>

      {b.max_agent_turns > 0 && (
        <Section title="BUDGET">
          <Row label="turns"    value={`${b.agent_turns}/${b.max_agent_turns}`} />
          <Row label="requests" value={`${b.http_requests}/${b.max_http_requests}`} />
          <Row label="elapsed"  value={`${b.elapsed_seconds.toFixed(0)}s/${b.max_duration_seconds}s`} />
          {b.stop_reason && <Row label="stopped" value={b.stop_reason} valueColor="red" />}
        </Section>
      )}

      <Section title="COST">
        <Row label="run cost"  value={`$${c.total_cost_usd.toFixed(4)}`} valueColor="green" />
        <Row label="calls"     value={String(c.call_count)} />
        <Row label="in tokens" value={c.total_input_tokens.toLocaleString()} />
        <Row label="out tokens" value={c.total_output_tokens.toLocaleString()} />
        <Row label="cached"    value={c.cache_read_tokens.toLocaleString()} valueColor="cyan" />
        <Row label="model"     value={c.model_id.split('.').pop()?.slice(0, 24) ?? ''} valueColor="gray" />
      </Section>

      <Section title="SUMMARY">
        <Row label="findings"  value={`${confirmed} confirmed`} valueColor="green" />
        <Row label="tests"     value={`${passed} pass  ${failed} fail  ${state.tests.length} total`} />
        <Row label="context"   value={`${state.context?.facts_count ?? 0} facts`} />
      </Section>

      {state.constitutions.length > 0 && (
        <Section title="CONSTITUTIONS">
          {state.constitutions.slice(0, 5).map((r, i) => (
            <Text key={i} dimColor>— {r.slice(0, 60)}{r.length > 60 ? '…' : ''}</Text>
          ))}
          {state.constitutions.length > 5 && (
            <Text dimColor>  +{state.constitutions.length - 5} more</Text>
          )}
        </Section>
      )}

    </Box>
  );
}
