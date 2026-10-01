"""
Generates the Vexor architecture diagram using matplotlib — precise layout,
no auto-routing surprises.
Run: python3 docs/diagrams/architecture.py
Output: docs/diagrams/01-system-overview.png
"""

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

# ── Palette ──────────────────────────────────────────────────────────────────
BG       = '#0a0e14'
SURFACE  = '#111820'
BORDER   = '#1e2d3d'
ACCENT   = '#00d4ff'
WARN     = '#f0a500'
OK       = '#39d353'
DIM      = '#586374'
TEXT     = '#c9d1d9'
RED      = '#e84040'

fig, ax = plt.subplots(figsize=(20, 13))
fig.patch.set_facecolor(BG)
ax.set_facecolor(BG)
ax.set_xlim(0, 20)
ax.set_ylim(0, 13)
ax.axis('off')

# ── Helpers ───────────────────────────────────────────────────────────────────

def box(x, y, w, h, title, lines=(), border=BORDER, title_color=ACCENT,
        bg=SURFACE, text_color=TEXT, title_size=8.5, body_size=7.5):
    rect = FancyBboxPatch((x, y), w, h,
                           boxstyle="round,pad=0.06",
                           linewidth=1.2, edgecolor=border, facecolor=bg, zorder=3)
    ax.add_patch(rect)
    # title
    ty = y + h - 0.22
    ax.text(x + w/2, ty, title, color=title_color, fontsize=title_size,
            ha='center', va='top', fontfamily='monospace',
            fontweight='bold', zorder=4)
    # body lines
    if lines:
        body = '\n'.join(lines)
        ax.text(x + w/2, ty - 0.25, body, color=text_color, fontsize=body_size,
                ha='center', va='top', fontfamily='monospace',
                linespacing=1.5, zorder=4)

def group(x, y, w, h, label, border=BORDER, bg='#0d1117'):
    rect = FancyBboxPatch((x, y), w, h,
                           boxstyle="round,pad=0.1",
                           linewidth=1.5, edgecolor=border, facecolor=bg,
                           linestyle='--', zorder=1)
    ax.add_patch(rect)
    ax.text(x + 0.15, y + h - 0.07, label, color=border, fontsize=7,
            ha='left', va='top', fontfamily='monospace', zorder=2)

def arrow(x1, y1, x2, y2, label='', color=DIM, lw=1.2):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle='->', color=color, lw=lw),
                zorder=5)
    if label:
        mx, my = (x1+x2)/2, (y1+y2)/2
        ax.text(mx + 0.05, my, label, color=DIM, fontsize=6.5,
                ha='left', va='center', fontfamily='monospace', zorder=6)

# ══════════════════════════════════════════════════════════════════════════════
# ROW 1 — Operator layer  (top)
# ══════════════════════════════════════════════════════════════════════════════
group(0.3, 11.0, 19.4, 1.7, 'OPERATOR LAYER', border=ACCENT, bg='#0a1018')

box(0.6,  11.2, 3.8, 1.3, 'TypeScript Ink TUI',
    ['vexor-tui/  ·  React + Ink v5',
     'log scroll · findings · tests',
     'context · overview panels'],
    border=ACCENT, title_color=ACCENT)

box(4.8,  11.2, 3.8, 1.3, 'Python CLI',
    ['python -m vexor.app_async',
     '--project <name>',
     '--tui  (JSON-line bridge)'],
    border=DIM, title_color=TEXT)

box(8.9,  11.2, 4.2, 1.3, 'Engagement Setup',
    ['scope · budget · credentials',
     'n user roles  (bearer/cookie/header)',
     'Bedrock token  (/token)'],
    border=WARN, title_color=WARN)

box(13.4, 11.2, 3.2, 1.3, 'JSON-Line Bridge',
    ['stdout: {type:log|state}',
     'stdin:  {type:input}',
     'state push every 1s'],
    border=DIM, title_color=DIM)

box(16.9, 11.2, 2.6, 1.3, 'Session Store',
    ['***REMOVED***  /  disk',
     'persists across runs',
     '--project scoped'],
    border=DIM, title_color=TEXT)

# ══════════════════════════════════════════════════════════════════════════════
# ROW 2 — Vexor Agent core
# ══════════════════════════════════════════════════════════════════════════════
group(0.3, 7.8, 10.2, 2.9, 'VEXOR AGENT  app_async.py', border=ACCENT, bg='#0a1018')

box(0.6, 9.2, 4.5, 1.3, 'Agent Loop + Prompt',
    ['phase prompts  ·  skill blocks',
     'auth conventions  ·  constitutions',
     'STITCH injection every 3 iters'],
    border=ACCENT, title_color=ACCENT)

box(5.4, 9.2, 4.8, 1.3, 'ToolRegistry  50 tools',
    ['http_request · webfetch · bash · web_search',
     'log_candidate_finding · log_test_case',
     'think · skill · set_phase · memory_*',
     'dispatch_testers · browser_*×8 · burp_*×8'],
    border=ACCENT, title_color=TEXT, title_size=7.5, body_size=6.8)

box(0.6, 8.0, 4.5, 1.0, 'Prompt Caching  (llm.py)',
    ['system + tools marked ephemeral',
     '~90% input cost savings  ·  50K token threshold'],
    border=DIM, title_color=TEXT, title_size=7.5)

box(5.4, 8.0, 4.8, 1.0, 'Context Compaction',
    ['compact at 50K tokens  ·  circuit-breaker on fail',
     'estimate caps injected skills at 2K chars/block'],
    border=DIM, title_color=TEXT, title_size=7.5)

# ══════════════════════════════════════════════════════════════════════════════
# ROW 2 right — Trust + LLM
# ══════════════════════════════════════════════════════════════════════════════
group(10.8, 7.8, 9.0, 2.9, 'TRUST BOUNDARIES  +  LLM', border=WARN, bg='#0d1008')

box(11.0, 9.2, 2.5, 1.3, 'ScopePolicy',
    ['host allowlist',
     'subdomain toggle',
     'off-scope blocked + logged'],
    border=WARN, title_color=WARN)

box(13.8, 9.2, 2.5, 1.3, 'ExecutionBudget',
    ['max turns · requests',
     'wall-clock time',
     'per-subagent caps'],
    border=WARN, title_color=WARN)

box(16.5, 9.2, 3.0, 1.3, 'CredentialStore',
    ['env-var backed only',
     '2-cred IDOR rule enforced',
     'auth_headers in session mem'],
    border=WARN, title_color=WARN)

box(11.0, 8.0, 2.5, 1.0, 'AWS Bedrock',
    ['Claude Sonnet / Opus',
     'HTTP invoke  ·  temperature only'],
    border=DIM, title_color=TEXT, title_size=7.5)

box(13.8, 8.0, 5.7, 1.0, 'Think Tool  (LLM-in-LLM)',
    ['senior pentester reasoning  ·  fresh context',
     'threat model · next move · severity · chain potential'],
    border=ACCENT, title_color=ACCENT, title_size=7.5)

# ══════════════════════════════════════════════════════════════════════════════
# ROW 3 — Sub-agents + Data + Skills
# ══════════════════════════════════════════════════════════════════════════════
group(0.3, 3.8, 6.5, 3.7, 'SUB-AGENT ORCHESTRATION  subagent.py',
      border='#c678dd', bg='#0d0a18')

box(0.6, 6.1, 6.0, 1.2, 'SubAgentOrchestrator',
    ['max 5 concurrent  ·  per-agent turn budget',
     'shared FindingStore  ·  auth from session memory'],
    border='#c678dd', title_color='#c678dd', title_size=8)

box(0.6, 4.9, 1.7, 1.0, 'IDOR/BOLA',
    ['2 creds required',
     'blocks if only 1'],
    border='#c678dd', title_color=TEXT, title_size=7.5)

box(2.5, 4.9, 1.7, 1.0, 'Injection',
    ['SQLi · XSS',
     'SSTI · XXE · Cmd'],
    border='#c678dd', title_color=TEXT, title_size=7.5)

box(4.4, 4.9, 2.1, 1.0, 'AuthZ · AuthN',
    ['SSRF · BizLogic',
     'Mass Assign · File'],
    border='#c678dd', title_color=TEXT, title_size=7.5)

box(0.6, 3.9, 5.9, 0.85, 'Specialist Prompts  (vexor-prompts/vuln/)',
    ['embedded WSTG skills  ·  3-gate confirmation  ·  FILE IMMEDIATELY rule'],
    border=DIM, title_color=DIM, title_size=7.2, body_size=6.8)

# Data layer
group(7.1, 3.8, 6.4, 3.7, 'DATA LAYER', border=OK, bg='#080d0a')

box(7.3, 6.1, 2.8, 1.2, 'FindingStore',
    ['confirmed → dismissed',
     'auto-verify on file',
     'operator approve/dismiss'],
    border=OK, title_color=OK)

box(10.3, 6.1, 2.9, 1.2, 'ReceiptStore',
    ['baseline + exploit pairs',
     'HTTP request/response',
     'receipt_id evidence chain'],
    border=OK, title_color=OK)

box(7.3, 4.7, 2.8, 1.2, 'StructuredContext',
    ['facts · techniques tested',
     'failed approaches',
     'completed tasks'],
    border=OK, title_color=OK)

box(10.3, 4.7, 2.9, 1.2, 'Attack Constitutions',
    ['built per confirmed finding',
     'background LLM call',
     'injected at session resume'],
    border=ACCENT, title_color=ACCENT)

box(7.3, 3.9, 5.9, 0.65, 'Session  ·  ***REMOVED***  ·  memory_read / memory_write',
    [],
    border=DIM, title_color=DIM, title_size=7.5)

# Skill corpus
group(13.8, 3.8, 6.0, 3.7, 'SKILL CORPUS  7600+', border=DIM, bg='#0a0a0d')

box(14.0, 6.3, 5.5, 0.95, 'OWASP WSTG  4.2  —  91 skills',
    ['INFO · CONF · IDNT · ATHN · ATHZ · SESS · INPV · CRYP · BUSL · CLNT'],
    border=DIM, title_color=TEXT, title_size=8, body_size=6.5)

box(14.0, 5.2, 2.5, 0.95, 'MITRE ATT&CK',
    ['14 tactic families',
     'technique + sub-technique'],
    border=DIM, title_color=TEXT, title_size=7.5)

box(16.7, 5.2, 2.8, 0.95, 'CIS Benchmarks',
    ['AWS · Azure · GCP',
     'Ubuntu · K8s · Nginx · Docker'],
    border=DIM, title_color=TEXT, title_size=7.5)

box(14.0, 4.1, 5.5, 0.95, 'NIST  SP800-171 r3  ·  CSF v2.0  ·  SP800-218 SSDF',
    ['17 control families  ·  6 CSF functions  ·  secure dev practices'],
    border=DIM, title_color=TEXT, title_size=7.5, body_size=6.8)

box(14.0, 3.9, 5.5, 0.0, '', [], border='none', bg=BG)  # spacer

# ══════════════════════════════════════════════════════════════════════════════
# Title
# ══════════════════════════════════════════════════════════════════════════════
ax.text(10, 12.85, 'VEXOR  —  Architecture Overview',
        color=ACCENT, fontsize=14, ha='center', va='center',
        fontfamily='monospace', fontweight='bold')
ax.text(10, 12.65, 'AI-powered autonomous penetration testing  ·  evidence-backed findings  ·  compound learning',
        color=DIM, fontsize=8, ha='center', va='center', fontfamily='monospace')

# ══════════════════════════════════════════════════════════════════════════════
# Arrows
# ══════════════════════════════════════════════════════════════════════════════
# TUI → Bridge
arrow(2.5, 11.2, 14.7, 11.2 + 1.3, color=ACCENT)
# CLI → Agent
arrow(2.7, 11.2, 3.3, 10.5, color=DIM)
# Engage → Agent
arrow(10.0, 11.2, 8.5, 10.5, label='/engage', color=WARN)
# Bridge → Agent
arrow(14.7, 11.2, 8.5, 10.5, color=DIM)
# Session ↔ Agent
arrow(17.5, 11.2, 17.5, 10.5, color=DIM)

# Agent → Trust
arrow(10.5, 9.2, 12.2, 10.5, color=WARN)
# Agent → Sub-agents
arrow(5.5, 7.8, 4.5, 7.5, label='dispatch_testers', color='#c678dd')
# Agent → Data
arrow(7.5, 7.8, 9.5, 7.5, color=OK)
# Agent → Skills
arrow(9.5, 7.8, 15.5, 7.5, color=DIM)
# Agent → LLM
arrow(8.0, 9.2, 12.2, 9.2, color=DIM)

# FindingStore → Constitutions
arrow(8.7, 5.7, 10.3, 5.3, label='on confirm', color=ACCENT)
# Constitutions → Agent prompt
arrow(11.7, 4.7, 5.0, 7.8, label='resume inject', color=ACCENT)

# Sub-agents → FindingStore
arrow(5.5, 5.5, 7.3, 5.7, color=OK)
# Sub-agents → Session (auth_headers)
arrow(3.5, 3.9, 9.5, 3.9, label='reads auth_headers', color=WARN)

plt.tight_layout(pad=0)
plt.savefig('docs/diagrams/01-system-overview.png',
            dpi=150, bbox_inches='tight',
            facecolor=BG, edgecolor='none')
print('Saved docs/diagrams/01-system-overview.png')
