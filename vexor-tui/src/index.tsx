#!/usr/bin/env tsx
import React, { useState, useEffect, useCallback, useRef } from 'react';
import { render } from 'ink';
import { spawn } from 'child_process';
import type { ChildProcess } from 'child_process';
import { createInterface } from 'readline';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

import { App } from './App.js';
import type { AppState, LogEvent, StateEvent, VexorEvent } from './types.js';

// ── Find the Python package root ─────────────────────────────────────────────
const __dir      = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(__dir, '..', '..'); // vexor-tui/src -> vexor-tui -> root

const PYTHON  = process.env['VEXOR_PYTHON'] ?? 'python3';
const PROJECT = process.argv[2] ?? 'default';
const MAX_LOGS = 2000;

// ── Bridge to Python ─────────────────────────────────────────────────────────
function Root() {
  const [appState, setAppState] = useState<AppState>({
    state:          null,
    logs:           [],
    activeTab:      'overview',
    selectedFinding: null,
    inputMode:      'command',
    engageStep:     0,
    connected:      false,
  });

  const childRef = useRef<ChildProcess | null>(null);

  // ── Spawn Python ────────────────────────────────────────────────────────
  useEffect(() => {
    const child = spawn(
      PYTHON,
      ['-m', 'vexor.app_async', '--project', PROJECT, '--tui'],
      {
        cwd: projectRoot,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env },
      },
    );
    childRef.current = child;

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });

    rl.on('line', (line: string) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const evt = JSON.parse(trimmed) as VexorEvent;
        handleEvent(evt);
      } catch {
        // Non-JSON line — treat as plain log
        setAppState(prev => ({
          ...prev,
          logs: [...prev.logs.slice(-MAX_LOGS + 1), {
            type: 'log',
            segments: [{ style: null, text: trimmed }],
            ts: new Date().toISOString(),
          }],
        }));
      }
    });

    child.on('error', (err: Error) => {
      setAppState(prev => ({
        ...prev,
        connected: false,
        logs: [...prev.logs, {
          type: 'log',
          segments: [{ style: 'red', text: `Process error: ${err.message}` }],
          ts: new Date().toISOString(),
        }],
      }));
    });

    child.on('exit', (code: number | null) => {
      setAppState(prev => ({
        ...prev,
        connected: false,
        logs: [...prev.logs, {
          type: 'log',
          segments: [{ style: 'yellow', text: `Python process exited (code ${code ?? '?'})` }],
          ts: new Date().toISOString(),
        }],
      }));
    });

    return () => {
      rl.close();
      child.kill('SIGTERM');
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ── Event handler ────────────────────────────────────────────────────────
  const handleEvent = useCallback((evt: VexorEvent) => {
    if (evt.type === 'log') {
      setAppState(prev => ({
        ...prev,
        connected: true,
        logs: [...prev.logs.slice(-MAX_LOGS + 1), evt as LogEvent],
      }));
    } else if (evt.type === 'state') {
      setAppState(prev => ({
        ...prev,
        connected: true,
        state: evt as StateEvent,
      }));
    }
  }, []);

    const onCommand = useCallback((cmd: string) => {
    const child = childRef.current;
    if (!child?.stdin?.writable) return;
    setAppState(prev => ({
      ...prev,
      logs: [...prev.logs.slice(-MAX_LOGS + 1), {
        type: 'log',
        segments: [{ style: 'bold', text: '› ' + cmd }],
        ts: new Date().toISOString(),
      }],
    }));
    child.stdin!.write(JSON.stringify({ type: 'input', text: cmd }) + '\n');
  }, []);

  // ── Quit ─────────────────────────────────────────────────────────────────
  const onQuit = useCallback(() => {
    childRef.current?.kill('SIGTERM');
    process.exit(0);
  }, []);

  return (
    <App
      appState={appState}
      onCommand={onCommand}
      onQuit={onQuit}
    />
  );
}

// ── Start ─────────────────────────────────────────────────────────────────────
const { unmount } = render(<Root />, {
  exitOnCtrlC: false,
});

process.on('SIGTERM', () => { unmount(); process.exit(0); });
process.on('SIGINT',  () => { unmount(); process.exit(0); });
