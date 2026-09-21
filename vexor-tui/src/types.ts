// ── Event types coming from the Python bridge ─────────────────────────────

export type LogStyle =
  | 'red' | 'green' | 'yellow' | 'cyan' | 'magenta'
  | 'blue' | 'dim' | 'bold' | 'white' | 'gray' | null;

export interface LogSegment {
  style: LogStyle;
  text: string;
}

export interface LogEvent {
  type: 'log';
  segments: LogSegment[];
  ts: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  endpoint: string;
  vector: string;
  status: 'confirmed' | 'dismissed' | 'candidate';
  created_at: string;
  observable_difference: string;
  operator_reviewed: boolean;
}

export interface TestCase {
  name: string;
  status: 'pass' | 'fail' | 'running' | 'pending' | 'skipped';
  actual_status?: string;
  result?: string;
  receipt_id?: string;
}

export interface Agent {
  name: string;
  status: 'running' | 'idle' | 'completed' | 'failed';
  findings: number;
}

export interface Budget {
  agent_turns: number;
  max_agent_turns: number;
  http_requests: number;
  max_http_requests: number;
  active_subagents: number;
  max_parallel_tasks: number;
  elapsed_seconds: number;
  max_duration_seconds: number;
  stop_reason?: string | null;
}

export interface Cost {
  total_cost_usd: number;
  total_input_tokens: number;
  total_output_tokens: number;
  cache_read_tokens: number;
  call_count: number;
  model_id: string;
}

export interface ContextSnapshot {
  target: string;
  phase: string;
  facts_count: number;
  techniques_tested: number;
  failed_approaches: number;
  completed_tasks: string[];
}

export interface StateEvent {
  type: 'state';
  running: boolean;
  target: string;
  phase: 'recon' | 'exploit' | 'report';
  scope: string[];
  engagement_configured: boolean;
  session_title: string;
  agents: Agent[];
  budget: Budget;
  cost: Cost;
  findings: Finding[];
  tests: TestCase[];
  context: ContextSnapshot;
  constitutions: string[];
  ts: string;
}

export type VexorEvent = LogEvent | StateEvent | { type: 'pong' };

// ── UI state ──────────────────────────────────────────────────────────────

export type ActiveTab = 'overview' | 'findings' | 'tests' | 'context';
export type ActivePanel = 'log' | 'detail';

export interface AppState {
  state: StateEvent | null;
  logs: LogEvent[];
  activeTab: ActiveTab;
  selectedFinding: Finding | null;
  inputMode: 'command' | 'engage';
  engageStep: number; // 0=target 1=scope 2=budget 3=creds
  connected: boolean;
}
