/**
 * Raw ANSI renderer — no Ink, no React, no layout engine.
 * Uses truecolor escape codes directly so output is identical on every
 * modern terminal regardless of theme.
 */

// ── Palette (truecolor) ──────────────────────────────────────────────────────
export const C = {
  reset:      '\x1b[0m',
  // Foreground rgb
  fg: (r: number, g: number, b: number) => `\x1b[38;2;${r};${g};${b}m`,
  // Background rgb
  bg: (r: number, g: number, b: number) => `\x1b[48;2;${r};${g};${b}m`,
  bold:       '\x1b[1m',
  dim:        '\x1b[2m',
  inverse:    '\x1b[7m',
  underline:  '\x1b[4m',

  // Named colours — explicit RGB so never theme-dependent
  accent:  '\x1b[38;2;0;212;255m',       // #00d4ff cyan
  warn:    '\x1b[38;2;240;165;0m',        // #f0a500 amber
  danger:  '\x1b[38;2;232;64;64m',        // #e84040 red
  ok:      '\x1b[38;2;57;211;83m',        // #39d353 green
  text:    '\x1b[38;2;201;209;217m',      // #c9d1d9 primary text
  sub:     '\x1b[38;2;139;148;158m',      // #8b949e secondary text
  muted:   '\x1b[38;2;86;99;116m',        // #586374 muted
  bgMain:  '\x1b[48;2;10;14;20m',         // #0a0e14 main bg
  bgSurf:  '\x1b[48;2;17;24;32m',         // #111820 surface
  bgPanel: '\x1b[48;2;13;19;26m',         // #0d131a panel bg

  // Severity
  critical: '\x1b[38;2;255;68;68m',
  high:     '\x1b[38;2;232;64;64m',
  medium:   '\x1b[38;2;240;165;0m',
  low:      '\x1b[38;2;57;211;83m',
  info:     '\x1b[38;2;86;99;116m',
} as const;

// ── Cursor / screen control ───────────────────────────────────────────────────
export const ESC = {
  altScreenOn:   '\x1b[?1049h',
  altScreenOff:  '\x1b[?1049l',
  clearScreen:   '\x1b[2J',
  home:          '\x1b[H',
  hideCursor:    '\x1b[?25l',
  showCursor:    '\x1b[?25h',
  move: (row: number, col: number) => `\x1b[${row};${col}H`,
  clearLine:     '\x1b[2K',
  eraseToEnd:    '\x1b[0K',
} as const;

// ── String helpers ────────────────────────────────────────────────────────────
/** Strip all ANSI escape sequences from a string. */
export function stripAnsi(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;]*m/g, '');
}

/** Pad/truncate a string to exactly `w` visible characters. */
export function pad(s: string, w: number, fill = ' '): string {
  const vis = stripAnsi(s).length;
  if (vis >= w) return s.slice(0, w + (s.length - vis)); // crude but works for pure text
  return s + fill.repeat(w - vis);
}

/** Draw a horizontal line of `char` with optional left/right labels. */
export function hline(w: number, char = '─', left = '', right = ''): string {
  const inner = w - stripAnsi(left).length - stripAnsi(right).length;
  return left + char.repeat(Math.max(0, inner)) + right;
}

// ── Frame buffer ──────────────────────────────────────────────────────────────
/**
 * Builds the full-screen output as a single string then writes it once.
 * Avoids flicker — one write per frame.
 */
export class Screen {
  private rows: number;
  private cols: number;
  private buf: string[] = [];

  constructor(rows: number, cols: number) {
    this.rows = rows;
    this.cols = cols;
  }

  resize(rows: number, cols: number) {
    this.rows = rows;
    this.cols = cols;
  }

  /** Write `text` at 1-based (row, col). Clips to screen bounds. */
  write(row: number, col: number, text: string) {
    if (row < 1 || row > this.rows) return;
    const vis = stripAnsi(text);
    const available = this.cols - col + 1;
    if (available <= 0) return;
    let out = text;
    if (vis.length > available) {
      // Truncate visible chars but keep ANSI codes before them
      out = text.slice(0, available + (text.length - vis.length));
    }
    this.buf.push(ESC.move(row, col) + out + C.reset);
  }

  /** Fill a row with background colour + spaces. */
  fillRow(row: number, bgCode: string) {
    this.buf.push(ESC.move(row, 1) + bgCode + ' '.repeat(this.cols) + C.reset);
  }

  /** Draw a vertical divider from row1 to row2 at col. */
  vline(col: number, row1: number, row2: number, char = '│', color = C.muted) {
    for (let r = row1; r <= row2; r++) {
      this.buf.push(ESC.move(r, col) + color + char + C.reset);
    }
  }

  /** Flush the buffer to stdout. */
  flush() {
    process.stdout.write(
      ESC.home + C.bgMain +
      this.buf.join('') +
      C.reset
    );
    this.buf = [];
  }
}
