/**
 * Vexor TUI — raw ANSI, no Ink, no React.
 *
 * Layout (3 columns):
 *
 *  ┌─ HEADER (1 row) ──────────────────────────────────────────────────────┐
 *  │ VEXOR │ ● LIVE │ TGT target │ [PHASE] │ status │ agents │ F n │ $cost │
 *  ├─ LOG (55%) ─────────────────────┬─ DETAIL (45%) ─────────────────────┤
 *  │ HH:MM:SS ► tool call line       │ [1:OVERVIEW][2:FINDINGS][3:TESTS]   │
 *  │ HH:MM:SS · normal line          │                                      │
 *  │          ...                    │  (panel content)                     │
 *  ├─ ACTION TICKER ─────────────────┴─────────────────────────────────────┤
 *  │ › input bar                                                            │
 *  └──────────────────────────────────────────────────────────────────────┘
 */

import { spawn } from 'child_process';
import type { ChildProcess } from 'child_process';
import { createInterface }    from 'readline';
import { resolve, dirname }   from 'path';
import { fileURLToPath }      from 'url';

import { C, ESC, Screen, pad, hline, stripAnsi } from './renderer.js';
import type { LogEvent, StateEvent, VexorEvent, Finding, TestCase, Agent } from './types.js';

// ── Config ───────────────────────────────────────────────────────────────────
const __dir      = dirname(fileURLToPath(import.meta.url));
const ROOT       = resolve(__dir, '..', '..');
const PYTHON     = process.env['VEXOR_PYTHON'] ?? 'python3';
const PROJECT    = process.argv[2] ?? 'default';
const MAX_LOGS   = 3000;
const FRAME_MS   = 80;   // ~12 fps — smooth but not wasteful
const TABS       = ['OVERVIEW', 'FINDINGS', 'TESTS', 'CONTEXT'] as const;
type  Tab        = typeof TABS[number];

// ── Style helpers ─────────────────────────────────────────────────────────────
const SEV_COLOR: Record<string, string> = {
  critical: C.critical, high: C.high, medium: C.medium, low: C.low, info: C.info,
};
const SEV_LABEL: Record<string, string> = {
  critical: 'CRIT', high: 'HIGH', medium: 'MED ', low: 'LOW ', info: 'INFO',
};
const STYLE_MAP: Record<string, string> = {
  red: C.danger, green: C.ok, yellow: C.warn, cyan: C.accent,
  magenta: '\x1b[38;2;198;120;221m', blue: '\x1b[38;2;79;195;247m',
  bold: C.bold + C.text, dim: C.muted, gray: C.sub, white: C.text,
};
const PHASE_COLOR: Record<string, string> = {
  recon: C.accent, exploit: C.warn, report: C.ok,
};

function ts(iso: string): string { return iso.slice(11, 19); }

// ── State ────────────────────────────────────────────────────────────────────
interface TUIState {
  connected:   boolean;
  agent:       StateEvent | null;
  logs:        LogEvent[];
  tab:         Tab;
  logScroll:   number;   // lines up from tail (0 = follow tail)
  findingIdx:  number;   // selected row in findings list
  mode:        'input' | 'nav';
  input:       string;   // current input buffer
}

const state: TUIState = {
  connected:  false,
  agent:      null,
  logs:       [],
  tab:        'OVERVIEW',
  logScroll:  0,
  findingIdx: 0,
  mode:       'input',
  input:      '',
};

// ── Screen ────────────────────────────────────────────────────────────────────
let ROWS = process.stdout.rows    ?? 40;
let COLS = process.stdout.columns ?? 160;
const scr = new Screen(ROWS, COLS);

process.stdout.on('resize', () => {
  ROWS = process.stdout.rows    ?? 40;
  COLS = process.stdout.columns ?? 160;
  scr.resize(ROWS, COLS);
  draw();
});

// ── Layout constants (recomputed on draw) ─────────────────────────────────────
function layout() {
  const logW    = Math.floor(COLS * 0.56);
  const detW    = COLS - logW - 1;   // -1 for divider
  const divCol  = logW + 1;
  const bodyR1  = 2;                 // first body row (after header)
  const bodyR2  = ROWS - 3;         // last body row (before action+input)
  const actRow  = ROWS - 2;
  const inpRow  = ROWS - 1;
  const bodyH   = bodyR2 - bodyR1 + 1;
  return { logW, detW, divCol, bodyR1, bodyR2, actRow, inpRow, bodyH };
}

// ── Draw ──────────────────────────────────────────────────────────────────────
function draw() {
  const { logW, detW, divCol, bodyR1, bodyR2, actRow, inpRow, bodyH } = layout();
  const s = state.agent;

  // ── Header row 1 ─────────────────────────────────────────────────────────
  scr.fillRow(1, C.bgSurf);
  let hdr = '';
  hdr += C.bold + C.accent + ' VEXOR ' + C.reset + C.bgSurf;
  hdr += C.muted + '│' + C.reset + C.bgSurf;
  if (state.connected) hdr += ' ' + C.ok + '●' + C.reset + C.bgSurf + C.ok + ' LIVE' + C.reset + C.bgSurf;
  else                  hdr += ' ' + C.warn + '○' + C.reset + C.bgSurf + C.warn + ' WAIT' + C.reset + C.bgSurf;
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  if (s?.target)  hdr += ' ' + C.sub + 'TGT ' + C.reset + C.bgSurf + C.bold + C.warn + s.target + C.reset + C.bgSurf;
  else            hdr += ' ' + C.muted + 'no target' + C.reset + C.bgSurf;
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  if (s) {
    const pc = PHASE_COLOR[s.phase] ?? C.text;
    hdr += ' ' + pc + C.inverse + C.bold + ` ${s.phase.toUpperCase()} ` + C.reset + C.bgSurf;
  }
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  if (s?.running)   hdr += ' ' + C.warn + '⬡ RUNNING' + C.reset + C.bgSurf;
  else              hdr += ' ' + C.ok   + '◇ IDLE'    + C.reset + C.bgSurf;
  // Agent dots
  if (s?.agents.length) {
    hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf + ' ';
    for (const a of s.agents) {
      const dc = a.status === 'running' ? C.warn : a.status === 'completed' ? C.ok : a.status === 'failed' ? C.danger : C.muted;
      hdr += dc + '●' + C.reset + C.bgSurf;
    }
  }
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  if (s?.budget) hdr += ' ' + C.sub + `T ${s.budget.agent_turns}/${s.budget.max_agent_turns}` + C.reset + C.bgSurf;
  if (s?.budget) hdr += ' ' + C.sub + `R ${s.budget.http_requests}/${s.budget.max_http_requests}` + C.reset + C.bgSurf;
  const conf = s?.findings.filter(f => f.status !== 'dismissed').length ?? 0;
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  hdr += ' ' + (conf > 0 ? C.accent : C.muted) + `F ${conf}` + C.reset + C.bgSurf;
  hdr += ' ' + C.muted + '│' + C.reset + C.bgSurf;
  if (s?.cost) hdr += ' ' + C.ok + '$' + s.cost.total_cost_usd.toFixed(4) + C.reset + C.bgSurf;
  scr.write(1, 1, hdr);

  // ── Body rows: fill backgrounds ───────────────────────────────────────────
  for (let r = bodyR1; r <= bodyR2; r++) {
    scr.fillRow(r, C.bgMain);
  }

  // ── Vertical divider ──────────────────────────────────────────────────────
  scr.vline(divCol, bodyR1, bodyR2, '│', C.muted);

  // ── Log panel ─────────────────────────────────────────────────────────────
  drawLog(bodyR1, bodyR2, logW);

  // ── Detail panel ─────────────────────────────────────────────────────────
  drawDetail(bodyR1, bodyR2, divCol + 1, detW);

  // ── Action ticker ─────────────────────────────────────────────────────────
  scr.fillRow(actRow, C.bgSurf);
  const aLine = getActionLine();
  if (aLine) scr.write(actRow, 2, C.muted + aLine.slice(0, COLS - 4) + C.reset);
  else       scr.write(actRow, 2, C.muted + `${state.logs.length} lines` + (state.logScroll > 0 ? `  ↑ +${state.logScroll}` : '  ∙ tail') + C.reset);

  // ── Input bar ─────────────────────────────────────────────────────────────
  scr.fillRow(inpRow, C.bgSurf);
  const inpColor  = state.mode === 'nav' ? C.muted : s?.running ? C.warn : C.accent;
  const prompt    = state.mode === 'nav' ? '  NAV ›  ' : s?.running ? '  ⬡ › '  : '  › ';
  const hint      = state.mode === 'nav' ? '  ↑↓:scroll  PgUp/Dn  1-4:tabs  Esc:input  q:quit' : '';
  const inputLine = inpColor + C.bold + prompt + C.reset + C.bgSurf + C.text + state.input + C.muted + hint + C.reset;
  scr.write(inpRow, 1, inputLine);
  // Cursor position after prompt+input
  if (state.mode === 'input') {
    const curCol = stripAnsi(prompt).length + state.input.length + 1;
    process.stdout.write(ESC.showCursor + ESC.move(inpRow, Math.min(curCol, COLS)));
  } else {
    process.stdout.write(ESC.hideCursor);
  }

  scr.flush();
}

// ── Log panel ─────────────────────────────────────────────────────────────────
function getActionLine(): string {
  for (let i = state.logs.length - 1; i >= 0; i--) {
    const plain = state.logs[i]!.segments.map(s => s.text).join('');
    if (plain.includes('[tool]') || plain.includes('Iteration') || plain.includes('Vuln added'))
      return plain.trim().slice(0, 120);
  }
  return '';
}

function drawLog(r1: number, r2: number, w: number) {
  const pageH  = r2 - r1 - 1; // reserve 1 for header
  const logs   = state.logs;
  const offset = state.logScroll;
  const total  = logs.length;
  const end    = offset > 0 ? Math.max(total - offset, pageH) : total;
  const start  = Math.max(end - pageH, 0);
  const slice  = logs.slice(start, end);

  // Header
  const atTail  = offset <= 0;
  const scrollHint = atTail
    ? C.muted + ' ∙ TAIL'
    : C.accent + ` ↑ +${offset}/${Math.max(total - pageH, 0)} ↓tail`;
  const running = state.agent?.running;
  const hdrLine = C.bold + C.accent + 'EXECUTION LOG' + C.reset + C.bgMain
    + C.muted + ' ' + '─'.repeat(6) + ' '
    + (running ? C.warn + '⬡ RUNNING' : C.ok + '◇ IDLE')
    + C.reset + C.bgMain + scrollHint + C.reset;
  scr.write(r1, 1, hdrLine);

  // Log rows
  for (let i = 0; i < pageH; i++) {
    const r   = r1 + 1 + i;
    const evt = slice[i];
    if (!evt) { scr.write(r, 1, ''); continue; }

    const plain = evt.segments.map(s => s.text).join('');
    const isTool = plain.includes('[tool]') || evt.segments.some(s => s.style === 'cyan' || s.style === 'magenta');
    const isCmd  = evt.segments.some(s => s.style === 'bold' && s.text.startsWith('›'));

    const timeStr = C.muted + ts(evt.ts) + ' ' + C.reset + C.bgMain;
    const prefix  = isTool ? C.accent + '►' : isCmd ? C.warn + '›' : C.muted + '·';
    let   body    = '';
    for (const seg of evt.segments) {
      const col = seg.style ? (STYLE_MAP[seg.style] ?? C.text) : C.text;
      body += col + seg.text + C.reset + C.bgMain;
    }

    const lineW = w - 11; // 8 time + 2 prefix + 1 space
    const full  = timeStr + prefix + ' ' + C.reset + C.bgMain + body;
    scr.write(r, 1, full);
  }
}

// ── Detail panel ─────────────────────────────────────────────────────────────
function drawDetail(r1: number, r2: number, x: number, w: number) {
  const h = r2 - r1 + 1;

  // Tab bar
  let tabBar = '';
  for (let i = 0; i < TABS.length; i++) {
    const t      = TABS[i]!;
    const active = t === state.tab;
    const count  = t === 'FINDINGS' ? (state.agent?.findings.filter(f => f.status !== 'dismissed').length ?? 0)
                 : t === 'TESTS'    ? (state.agent?.tests.length ?? 0) : null;
    const label  = ` ${i+1}:${t}${count !== null ? `(${count})` : ''} `;
    if (active) tabBar += C.accent + C.inverse + C.bold + label + C.reset + C.bgMain;
    else        tabBar += C.muted + label + C.reset + C.bgMain;
  }
  scr.write(r1, x, tabBar);

  const cr1 = r1 + 1;
  const ch  = h - 1;

  switch (state.tab) {
    case 'OVERVIEW':  drawOverview(cr1, ch, x, w); break;
    case 'FINDINGS':  drawFindings(cr1, ch, x, w); break;
    case 'TESTS':     drawTests(cr1, ch, x, w);    break;
    case 'CONTEXT':   drawContext(cr1, ch, x, w);  break;
  }
}

// ── OVERVIEW ──────────────────────────────────────────────────────────────────
function drawOverview(r1: number, h: number, x: number, w: number) {
  const s = state.agent;
  if (!s) { scr.write(r1, x, C.muted + ' Waiting for Vexor…' + C.reset); return; }

  const half = Math.floor(w / 2) - 1;
  let   row  = r1;

  function lbl(label: string, val: string, col: string = C.text) {
    scr.write(row++, x, C.muted + label.padEnd(12) + C.reset + C.bgMain + col + val + C.reset);
  }
  function sect(title: string) {
    scr.write(row++, x, C.accent + C.bold + '─ ' + title + ' ' + '─'.repeat(Math.max(0, half - title.length - 3)) + C.reset);
  }

  // Left column: target / agents / summary
  sect('TARGET');
  lbl('host',    s.target    || '—',         C.warn);
  lbl('phase',   s.phase.toUpperCase(),       PHASE_COLOR[s.phase] ?? C.text);
  lbl('session', s.session_title || '—',      C.sub);
  if (s.scope.length) lbl('scope', s.scope.join(', '), C.muted);
  row++;

  sect('AGENTS');
  for (const a of s.agents) {
    const dot = a.status === 'running' ? C.warn + '⬡' : a.status === 'completed' ? C.ok + '✓' : C.muted + '○';
    scr.write(row++, x,
      dot + C.reset + C.bgMain + ' ' + C.text + a.name.padEnd(18) + C.reset +
      C.muted + a.status + (a.findings > 0 ? C.ok + `  ${a.findings}f` : '') + C.reset);
  }
  row++;

  sect('SUMMARY');
  const conf = s.findings.filter(f => f.status !== 'dismissed').length;
  const pass = s.tests.filter(t => t.status === 'pass').length;
  const fail = s.tests.filter(t => t.status === 'fail').length;
  lbl('findings', `${conf} confirmed`,                                  C.accent);
  lbl('tests',    `${pass} pass  ${fail} fail  ${s.tests.length} total`, C.text);
  lbl('facts',    String(s.context?.facts_count ?? 0),                  C.sub);

  // Right column: budget fill bars + cost
  const rb = state.agent?.budget;
  const rc = state.agent?.cost;
  let rr   = r1;
  const rx = x + half + 2;

  function bar(label: string, used: number, max: number) {
    const pct   = max > 0 ? used / max : 0;
    const bw    = 16;
    const fill  = Math.round(pct * bw);
    const color = pct > 0.8 ? C.danger : pct > 0.5 ? C.warn : C.ok;
    const b     = color + '█'.repeat(fill) + C.muted + '░'.repeat(bw - fill) + C.reset + C.bgMain;
    scr.write(rr++, rx, C.muted + label.padEnd(8) + C.reset + C.bgMain + b + ' ' + C.sub + `${used}/${max}` + C.reset);
  }

  scr.write(rr++, rx, C.accent + C.bold + '─ BUDGET ─────────────' + C.reset);
  if (rb) {
    bar('turns',    rb.agent_turns,    rb.max_agent_turns);
    bar('requests', rb.http_requests,  rb.max_http_requests);
    bar('time',     Math.round(rb.elapsed_seconds), rb.max_duration_seconds);
    if (rb.stop_reason) scr.write(rr++, rx, C.danger + 'stopped: ' + rb.stop_reason + C.reset);
  }
  rr++;
  scr.write(rr++, rx, C.accent + C.bold + '─ COST ───────────────' + C.reset);
  if (rc) {
    scr.write(rr++, rx, C.muted + 'run cost  ' + C.ok   + C.bold + '$' + rc.total_cost_usd.toFixed(4) + C.reset);
    scr.write(rr++, rx, C.muted + 'calls     ' + C.text + String(rc.call_count)                        + C.reset);
    scr.write(rr++, rx, C.muted + 'in tokens ' + C.text + rc.total_input_tokens.toLocaleString()       + C.reset);
    scr.write(rr++, rx, C.muted + 'out tokens' + C.text + rc.total_output_tokens.toLocaleString()      + C.reset);
    scr.write(rr++, rx, C.muted + 'cached    ' + C.accent + rc.cache_read_tokens.toLocaleString()      + C.reset);
    scr.write(rr++, rx, C.muted + 'model     ' + C.sub + (rc.model_id.split('.').pop()?.slice(0,22) ?? '') + C.reset);
  }

  // Constitutions
  if (s.constitutions.length) {
    row++;
    sect('CONSTITUTIONS');
    for (const c of s.constitutions.slice(0, Math.max(0, r1 + h - row - 1))) {
      scr.write(row++, x, C.muted + '— ' + c.slice(0, half - 3) + C.reset);
    }
  }
}

// ── FINDINGS ──────────────────────────────────────────────────────────────────
function drawFindings(r1: number, h: number, x: number, w: number) {
  const findings = state.agent?.findings ?? [];
  const sorted   = [...findings].sort((a, b) =>
    ['critical','high','medium','low','info'].indexOf(a.severity) -
    ['critical','high','medium','low','info'].indexOf(b.severity)
  );
  const idx     = state.findingIdx;
  const sel     = sorted[idx] ?? null;

  const tableH  = sel ? Math.floor(h * 0.45) : h - 2;
  const detailH = sel ? h - tableH - 2 : 0;

  // Column header
  scr.write(r1, x,
    C.muted + C.bold +
    ' SEV  ' + 'TITLE'.padEnd(30) + ' ' + 'ENDPOINT'.padEnd(24) + ' STATUS' +
    C.reset);

  for (let i = 0; i < tableH; i++) {
    const r = r1 + 1 + i;
    const f = sorted[i];
    if (!f) continue;
    const isSelected = i === idx;
    const sc         = SEV_COLOR[f.severity] ?? C.text;
    const sevLabel   = SEV_LABEL[f.severity] ?? '    ';
    const dismissed  = f.status === 'dismissed';
    const approved   = f.operator_reviewed;
    const statusStr  = dismissed ? 'dismissed' : approved ? 'approved ✓' : 'confirmed';
    const statusCol  = dismissed ? C.muted : approved ? C.ok : C.accent;
    const prefix     = isSelected ? C.bgSurf + C.bold : C.bgMain + (dismissed ? C.muted : '');

    scr.write(r, x,
      prefix +
      sc + ` ${sevLabel} ` + C.reset + (isSelected ? C.bgSurf : C.bgMain) +
      C.text + f.title.slice(0,30).padEnd(30) + ' ' +
      C.sub  + f.endpoint.slice(0,24).padEnd(24) + ' ' +
      statusCol + statusStr +
      C.reset
    );
  }

  if (sorted.length === 0) scr.write(r1 + 1, x, C.muted + ' No findings yet.' + C.reset);

  // Detail
  if (sel && detailH > 0) {
    const dr1 = r1 + tableH + 2;
    scr.write(dr1 - 1, x, C.muted + '─'.repeat(w) + C.reset);
    scr.write(dr1, x,
      SEV_COLOR[sel.severity] + C.bold + ` ${SEV_LABEL[sel.severity]} ` + C.reset +
      C.bold + C.text + sel.title.slice(0, w - 10) + C.reset +
      C.muted + '  ' + new Date(sel.created_at).toLocaleTimeString() + C.reset
    );
    scr.write(dr1 + 1, x, C.muted + 'endpoint ' + C.warn  + sel.endpoint.slice(0, w - 12) + C.reset);
    scr.write(dr1 + 2, x, C.muted + 'vector   ' + C.text  + sel.vector + C.reset);
    const diff = sel.observable_difference;
    const dw   = Math.floor(w / 2) - 2;
    scr.write(dr1 + 3, x, C.muted + 'DIFF' + C.reset);
    const lines = diff.split('\n').slice(0, detailH - 5);
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i] ?? '';
      const col = ln.startsWith('-') ? C.danger : ln.startsWith('+') ? C.ok : C.sub;
      scr.write(dr1 + 4 + i, x, col + ln.slice(0, w - 2) + C.reset);
    }
    if (sel.operator_reviewed)
      scr.write(dr1 + 4 + lines.length, x, C.ok + C.bold + '✓ Operator approved' + C.reset);
  }
}

// ── TESTS ─────────────────────────────────────────────────────────────────────
function drawTests(r1: number, h: number, x: number, w: number) {
  const tests = state.agent?.tests ?? [];
  const pass  = tests.filter(t => t.status === 'pass').length;
  const fail  = tests.filter(t => t.status === 'fail').length;
  const run   = tests.filter(t => t.status === 'running').length;
  const pend  = tests.length - pass - fail - run;

  // Summary bar
  scr.write(r1, x,
    C.ok    + `✓ ${pass}` + C.reset + C.bgMain + '  ' +
    C.danger+ `✗ ${fail}` + C.reset + C.bgMain + '  ' +
    C.warn  + `⬡ ${run}`  + C.reset + C.bgMain + '  ' +
    C.muted + `○ ${pend}` + C.reset + C.bgMain + '  ' +
    C.sub   + `(${tests.length})` + C.reset
  );
  // Column header
  scr.write(r1 + 1, x, C.muted + C.bold + 'ST ' + 'TEST'.padEnd(44) + ' CODE' + C.reset);

  const visible = [...tests].reverse().slice(0, h - 3);
  const ICONS: Record<string, { icon: string; color: string }> = {
    pass:    { icon: '✓', color: C.ok },
    fail:    { icon: '✗', color: C.danger },
    running: { icon: '⬡', color: C.warn },
    pending: { icon: '○', color: C.muted },
    skipped: { icon: '–', color: C.muted },
  };
  for (let i = 0; i < visible.length; i++) {
    const t = visible[i]!;
    const { icon, color } = ICONS[t.status] ?? { icon: '?', color: C.sub };
    const isFail = t.status === 'fail';
    scr.write(r1 + 2 + i, x,
      color + icon + ' ' + C.reset + C.bgMain +
      (isFail ? C.danger : C.text) + (t.name ?? '').slice(0,44).padEnd(44) + ' ' +
      C.muted + String(t.actual_status ?? t.result ?? '').slice(0,6) + C.reset
    );
  }
  if (tests.length === 0) scr.write(r1 + 2, x, C.muted + ' No tests yet.' + C.reset);
}

// ── CONTEXT ───────────────────────────────────────────────────────────────────
function drawContext(r1: number, h: number, x: number, w: number) {
  const s   = state.agent;
  const ctx = s?.context;
  if (!ctx) { scr.write(r1, x, C.muted + ' No context yet.' + C.reset); return; }

  let row = r1;
  scr.write(row++, x,
    C.muted + `facts: ${ctx.facts_count}` + '  ' +
    `techniques: ${ctx.techniques_tested}` + '  ' +
    `failed: ${ctx.failed_approaches}` + C.reset
  );

  row++;
  scr.write(row++, x, C.accent + C.bold + '─ COMPLETED TASKS ' + '─'.repeat(Math.max(0, w - 20)) + C.reset);
  const tasks = ctx.completed_tasks.slice(-Math.floor(h / 2));
  for (const t of tasks) {
    if (row >= r1 + h) break;
    scr.write(row++, x, C.ok + '✓ ' + C.muted + t.slice(0, w - 4) + C.reset);
  }
  if (!tasks.length) scr.write(row++, x, C.muted + '  none yet' + C.reset);

  if (s?.constitutions.length) {
    row++;
    if (row < r1 + h) scr.write(row++, x, C.accent + C.bold + '─ CONSTITUTIONS ' + '─'.repeat(Math.max(0, w - 18)) + C.reset);
    for (const c of s.constitutions) {
      if (row >= r1 + h) break;
      scr.write(row++, x, C.muted + '— ' + c.slice(0, w - 4) + C.reset);
    }
  }
}

// ── Python bridge ─────────────────────────────────────────────────────────────
let child: ChildProcess | null = null;

function sendCmd(text: string) {
  if (!child?.stdin?.writable) return;
  child.stdin.write(JSON.stringify({ type: 'input', text }) + '\n');
  // Echo locally
  state.logs.push({
    type: 'log',
    segments: [{ style: 'bold', text: '› ' + text }],
    ts: new Date().toISOString(),
  });
  if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
  state.logScroll = 0;
}

function handleEvent(evt: VexorEvent) {
  if (evt.type === 'log') {
    state.connected = true;
    state.logs.push(evt as LogEvent);
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
  } else if (evt.type === 'state') {
    state.connected = true;
    state.agent = evt as StateEvent;
  }
}

function spawnPython() {
  child = spawn(PYTHON, ['-m', 'vexor.app_async', '--project', PROJECT, '--tui'], {
    cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env },
  });

  const rl = createInterface({ input: child.stdout!, crlfDelay: Infinity });
  rl.on('line', (line: string) => {
    const t = line.trim();
    if (!t) return;
    try { handleEvent(JSON.parse(t) as VexorEvent); }
    catch {
      state.logs.push({ type: 'log', segments: [{ style: null, text: t }], ts: new Date().toISOString() });
    }
  });

  child.on('error', (err: Error) => {
    state.logs.push({ type: 'log', segments: [{ style: 'red', text: `Error: ${err.message}` }], ts: new Date().toISOString() });
    state.connected = false;
  });
  child.on('exit', (code) => {
    state.logs.push({ type: 'log', segments: [{ style: 'yellow', text: `Python exited (${code ?? '?'})` }], ts: new Date().toISOString() });
    state.connected = false;
  });
}

// ── Input handling ────────────────────────────────────────────────────────────
const QUIT_CMDS = new Set(['/stop', '/q', '/quit', '/exit']);

function quit() {
  clearInterval(frameTimer);
  child?.kill('SIGTERM');
  process.stdout.write(ESC.showCursor + ESC.altScreenOff);
  process.exit(0);
}

function handleKey(key: Buffer) {
  const k = key.toString();

  // Ctrl-C always quits
  if (k === '\x03') { quit(); return; }

  if (state.mode === 'input') {
    if (k === '\x1b') { state.mode = 'nav'; return; }               // Esc → nav (only bare Esc)
    if (k === '\r' || k === '\n') {                                  // Enter
      const cmd = state.input.trim();
      state.input = '';
      if (cmd) {
        sendCmd(cmd);
        if (QUIT_CMDS.has(cmd.toLowerCase().split(' ')[0] ?? '')) {
          setTimeout(quit, 200);
        }
      }
      return;
    }
    if (k === '\x7f' || k === '\b') {                               // Backspace
      state.input = state.input.slice(0, -1);
      return;
    }
    // Accept any printable chars — handles both single keypresses and pastes.
    // Filter out control chars (< 0x20) and lone escape sequences.
    // eslint-disable-next-line no-control-regex
    const printable = k.replace(/[\x00-\x1f\x7f]/g, '');
    if (printable.length > 0) {
      state.input += printable;
      return;
    }
    return;
  }

  // Nav mode
  const s      = state.agent;
  const logs   = state.logs;
  const layout_= layout();
  const pageH  = layout_.bodyH - 1;
  const maxScr = Math.max(logs.length - pageH, 0);

  if (k === '\x1b') { state.mode = 'input'; return; }              // Esc → input
  if (k === 'q' || k === 'Q') { quit(); return; }

  // Arrow keys
  if (k === '\x1b[A') {  // Up
    if (state.tab === 'FINDINGS') {
      const len = s?.findings.length ?? 0;
      state.findingIdx = Math.max(0, state.findingIdx - 1);
    } else {
      state.logScroll = Math.min(state.logScroll + 1, maxScr);
    }
    return;
  }
  if (k === '\x1b[B') {  // Down
    if (state.tab === 'FINDINGS') {
      const len = (s?.findings.length ?? 1) - 1;
      state.findingIdx = Math.min(len, state.findingIdx + 1);
    } else {
      state.logScroll = Math.max(state.logScroll - 1, 0);
    }
    return;
  }
  if (k === '\x1b[5~') { state.logScroll = Math.min(state.logScroll + Math.floor(pageH / 2), maxScr); return; } // PgUp
  if (k === '\x1b[6~') { state.logScroll = Math.max(state.logScroll - Math.floor(pageH / 2), 0);     return; } // PgDn

  // Tab switch
  if (k === '\t') {
    const idx = TABS.indexOf(state.tab);
    state.tab = TABS[(idx + 1) % TABS.length]!;
    return;
  }
  if (k === '1') { state.tab = 'OVERVIEW'; return; }
  if (k === '2') { state.tab = 'FINDINGS'; return; }
  if (k === '3') { state.tab = 'TESTS';    return; }
  if (k === '4') { state.tab = 'CONTEXT';  return; }

  // Finding actions
  if (k === 'd') {
    const f = (s?.findings ?? [])[state.findingIdx];
    if (f) { sendCmd(`/dismiss ${f.id} false-positive`); }
    return;
  }
  if (k === 'a') {
    const f = (s?.findings ?? [])[state.findingIdx];
    if (f) { sendCmd(`/approve ${f.id}`); }
    return;
  }

  // Any printable → back to input mode
  if (k.length === 1 && k >= ' ') {
    state.mode  = 'input';
    state.input = k;
  }
}

// ── Main ──────────────────────────────────────────────────────────────────────
process.stdout.write(ESC.altScreenOn + ESC.hideCursor + C.bgMain + ESC.clearScreen);

process.stdin.setRawMode(true);
process.stdin.resume();
process.stdin.on('data', handleKey);

spawnPython();

const frameTimer = setInterval(draw, FRAME_MS);
draw();

process.on('SIGTERM', quit);
process.on('SIGINT',  quit);
