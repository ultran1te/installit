import type { TerminalChunkEvent } from '$lib/types/telemetry';

export interface AnsiStyle {
	fg: string | null;
	bg: string | null;
	bold: boolean;
	dim: boolean;
	italic: boolean;
	underline: boolean;
	inverse: boolean;
}

export interface RenderedSpan {
	text: string;
	css: string;
}

export interface RenderedTerminalLine {
	lineNumber: number;
	ts: string;
	text: string;
	spans: RenderedSpan[];
}

interface Cell {
	ch: string;
	css: string;
}

interface LineBuffer {
	cells: Cell[];
	ts: string;
}

// Restrained Cloudflare-dark ANSI palette (readable on #08090B, zero harsh neon)
const ANSI_16: string[] = [
	'#3A404A', // 0 black (bright enough to read on #08090B)
	'#F87171', // 1 red
	'#34D399', // 2 green
	'#FBBF24', // 3 yellow
	'#60A5FA', // 4 blue
	'#C084FC', // 5 magenta
	'#22D3EE', // 6 cyan
	'#D4D7DC', // 7 white
	'#687076', // 8 bright black
	'#FCA5A5', // 9 bright red
	'#6EE7B7', // 10 bright green
	'#FDE68A', // 11 bright yellow
	'#93C5FD', // 12 bright blue
	'#D8B4FE', // 13 bright magenta
	'#67E8F9', // 14 bright cyan
	'#F4F5F7' // 15 bright white
];

function ansi256ToCss(code: number): string | null {
	if (!Number.isFinite(code) || code < 0 || code > 255) return null;
	if (code < 16) return ANSI_16[code];
	if (code < 232) {
		const idx = code - 16;
		const r = Math.floor(idx / 36);
		const g = Math.floor((idx % 36) / 6);
		const b = idx % 6;
		const conv = (v: number) => (v === 0 ? 0 : 55 + v * 40);
		return `rgb(${conv(r)},${conv(g)},${conv(b)})`;
	}
	const gray = 8 + (code - 232) * 10;
	return `rgb(${gray},${gray},${gray})`;
}

function defaultStyle(): AnsiStyle {
	return {
		fg: null,
		bg: null,
		bold: false,
		dim: false,
		italic: false,
		underline: false,
		inverse: false
	};
}

function styleToCss(s: AnsiStyle): string {
	const parts: string[] = [];
	const fg = s.inverse ? (s.bg ?? '#08090B') : s.fg;
	const bg = s.inverse ? (s.fg ?? '#ECEDEE') : s.bg;
	if (fg) parts.push(`color:${fg}`);
	if (bg) parts.push(`background:${bg}`);
	if (s.bold) parts.push('font-weight:600');
	if (s.dim) parts.push('opacity:0.65');
	if (s.italic) parts.push('font-style:italic');
	if (s.underline) parts.push('text-decoration:underline');
	return parts.join(';');
}

function applySgr(style: AnsiStyle, params: number[]): void {
	const codes = params.length === 0 ? [0] : params;
	for (let i = 0; i < codes.length; i++) {
		const c = codes[i];
		if (c === 0) {
			Object.assign(style, defaultStyle());
		} else if (c === 1) {
			style.bold = true;
		} else if (c === 2) {
			style.dim = true;
		} else if (c === 3) {
			style.italic = true;
		} else if (c === 4) {
			style.underline = true;
		} else if (c === 7) {
			style.inverse = true;
		} else if (c === 22) {
			style.bold = false;
			style.dim = false;
		} else if (c === 23) {
			style.italic = false;
		} else if (c === 24) {
			style.underline = false;
		} else if (c === 27) {
			style.inverse = false;
		} else if (c >= 30 && c <= 37) {
			style.fg = ANSI_16[c - 30];
		} else if (c === 39) {
			style.fg = null;
		} else if (c >= 40 && c <= 47) {
			style.bg = ANSI_16[c - 40];
		} else if (c === 49) {
			style.bg = null;
		} else if (c >= 90 && c <= 97) {
			style.fg = ANSI_16[c - 90 + 8];
		} else if (c >= 100 && c <= 107) {
			style.bg = ANSI_16[c - 100 + 8];
		} else if ((c === 38 || c === 48) && i + 1 < codes.length) {
			const isFg = c === 38;
			const mode = codes[i + 1];
			if (mode === 5 && i + 2 < codes.length) {
				const color = ansi256ToCss(codes[i + 2]);
				if (isFg) style.fg = color;
				else style.bg = color;
				i += 2;
			} else if (mode === 2 && i + 4 < codes.length) {
				const r = Math.max(0, Math.min(255, codes[i + 2]));
				const g = Math.max(0, Math.min(255, codes[i + 3]));
				const b = Math.max(0, Math.min(255, codes[i + 4]));
				const rgb = `rgb(${r},${g},${b})`;
				if (isFg) style.fg = rgb;
				else style.bg = rgb;
				i += 4;
			}
		}
	}
}

function formatShortTime(iso: string): string {
	if (!iso) return '';
	try {
		const d = new Date(iso);
		if (Number.isNaN(d.getTime())) return '';
		return d.toISOString().slice(11, 23);
	} catch {
		return '';
	}
}

/**
 * Replays streamed PTY chunks through a lightweight VT100/ANSI screen buffer.
 * Handles arbitrary chunk splits, \r carriage returns (curl/wget progress bars),
 * CSI cursor positioning & line erasure ([1G, [0K, [2K, [nA..D — npm/pnpm spinners),
 * OSC sequences, and SGR colors.
 */
export function renderTerminalChunks(chunks: TerminalChunkEvent[]): RenderedTerminalLine[] {
	if (chunks.length === 0) return [];

	const lines: LineBuffer[] = [{ cells: [], ts: formatShortTime(chunks[0].ts) }];
	let row = 0;
	let col = 0;
	let savedRow = 0;
	let savedCol = 0;
	const style = defaultStyle();
	let currentCss = '';

	// Parser state persists across chunk boundaries so split escape sequences never leak
	type ParseState = 'normal' | 'esc' | 'csi' | 'osc' | 'osc_esc' | 'charset';
	let state: ParseState = 'normal';
	let csiBuf = '';

	const ensureRow = (r: number, ts: string): LineBuffer => {
		while (lines.length <= r) {
			lines.push({ cells: [], ts });
		}
		if (!lines[r].ts && ts) {
			lines[r].ts = ts;
		}
		return lines[r];
	};

	const putChar = (ch: string, ts: string): void => {
		const line = ensureRow(row, ts);
		line.ts = ts || line.ts;
		while (line.cells.length < col) {
			line.cells.push({ ch: ' ', css: '' });
		}
		line.cells[col] = { ch, css: currentCss };
		col += 1;
	};

	const handleCsi = (rawParams: string, finalCh: string, ts: string): void => {
		// Ignore private-mode sequences like ?25l, ?25h, ?2004h, >0c
		if (
			rawParams.startsWith('?') ||
			rawParams.startsWith('>') ||
			rawParams.startsWith('=') ||
			rawParams.startsWith('<')
		) {
			return;
		}

		const numParts =
			rawParams.length === 0
				? []
				: rawParams.split(';').map((p) => {
						const n = Number.parseInt(p, 10);
						return Number.isNaN(n) ? 0 : n;
					});

		const p1 = (fallback: number) => (numParts.length > 0 && numParts[0] > 0 ? numParts[0] : fallback);

		switch (finalCh) {
			case 'm': {
				applySgr(style, numParts);
				currentCss = styleToCss(style);
				break;
			}
			case 'G':
			case '`': {
				// Cursor Horizontal Absolute (1-based)
				col = Math.max(0, p1(1) - 1);
				break;
			}
			case 'K': {
				// Erase in Line: 0 = cursor to EOL, 1 = BOL to cursor, 2 = entire line
				const mode = numParts[0] ?? 0;
				const line = ensureRow(row, ts);
				if (mode === 0) {
					line.cells.length = Math.min(line.cells.length, col);
				} else if (mode === 1) {
					const end = Math.min(line.cells.length, col + 1);
					for (let k = 0; k < end; k++) {
						line.cells[k] = { ch: ' ', css: '' };
					}
				} else if (mode === 2) {
					line.cells.length = 0;
				}
				break;
			}
			case 'J': {
				// Erase in Display
				const mode = numParts[0] ?? 0;
				const line = ensureRow(row, ts);
				if (mode === 0) {
					line.cells.length = Math.min(line.cells.length, col);
					lines.length = row + 1;
				} else if (mode === 2 || mode === 3) {
					lines.length = 1;
					lines[0] = { cells: [], ts };
					row = 0;
					col = 0;
				}
				break;
			}
			case 'A': {
				// Cursor Up
				row = Math.max(0, row - p1(1));
				break;
			}
			case 'B': {
				// Cursor Down
				row += p1(1);
				ensureRow(row, ts);
				break;
			}
			case 'C': {
				// Cursor Forward
				col += p1(1);
				break;
			}
			case 'D': {
				// Cursor Back
				col = Math.max(0, col - p1(1));
				break;
			}
			case 'E': {
				// Cursor Next Line
				row += p1(1);
				col = 0;
				ensureRow(row, ts);
				break;
			}
			case 'F': {
				// Cursor Previous Line
				row = Math.max(0, row - p1(1));
				col = 0;
				break;
			}
			case 'H':
			case 'f': {
				// Cursor Position (row;col) relative to top of current active window
				const targetRow = Math.max(0, p1(1) - 1);
				const targetCol = Math.max(0, (numParts[1] && numParts[1] > 0 ? numParts[1] : 1) - 1);
				row = Math.min(targetRow, lines.length);
				col = targetCol;
				ensureRow(row, ts);
				break;
			}
			case 's': {
				savedRow = row;
				savedCol = col;
				break;
			}
			case 'u': {
				row = savedRow;
				col = savedCol;
				ensureRow(row, ts);
				break;
			}
			default:
				// Other CSI sequences (scroll regions, device status reports) ignored safely
				break;
		}
	};

	for (const chunk of chunks) {
		const ts = formatShortTime(chunk.ts);
		const data = chunk.data;
		for (let i = 0; i < data.length; i++) {
			const ch = data[i];
			const code = data.charCodeAt(i);

			if (state === 'normal') {
				if (code === 0x1b) {
					state = 'esc';
				} else if (ch === '\r') {
					col = 0;
				} else if (ch === '\n') {
					row += 1;
					// Treat bare \n (pipe fallback without ONLCR) as newline + col 0
					col = 0;
					ensureRow(row, ts);
				} else if (ch === '\b') {
					col = Math.max(0, col - 1);
				} else if (ch === '\t') {
					const spaces = 8 - (col % 8);
					for (let s = 0; s < spaces; s++) putChar(' ', ts);
				} else if (code === 0x07 || code === 0x00 || (code < 0x20 && code !== 0x09)) {
					// Ignore BEL, NUL, and non-printable C0 controls
				} else {
					putChar(ch, ts);
				}
			} else if (state === 'esc') {
				if (ch === '[') {
					state = 'csi';
					csiBuf = '';
				} else if (ch === ']') {
					state = 'osc';
				} else if (ch === '(' || ch === ')' || ch === '*' || ch === '+') {
					state = 'charset';
				} else if (ch === '7') {
					savedRow = row;
					savedCol = col;
					state = 'normal';
				} else if (ch === '8') {
					row = savedRow;
					col = savedCol;
					ensureRow(row, ts);
					state = 'normal';
				} else {
					state = 'normal';
				}
			} else if (state === 'charset') {
				state = 'normal';
			} else if (state === 'csi') {
				if (code >= 0x40 && code <= 0x7e) {
					handleCsi(csiBuf, ch, ts);
					csiBuf = '';
					state = 'normal';
				} else if (csiBuf.length < 64) {
					csiBuf += ch;
				} else {
					csiBuf = '';
					state = 'normal';
				}
			} else if (state === 'osc') {
				if (code === 0x07) {
					state = 'normal';
				} else if (code === 0x1b) {
					state = 'osc_esc';
				}
			} else if (state === 'osc_esc') {
				state = ch === '\\' ? 'normal' : 'osc';
			}
		}
	}

	// Trim trailing completely empty lines produced by final newline
	let endIdx = lines.length;
	while (endIdx > 1 && lines[endIdx - 1].cells.length === 0) {
		endIdx -= 1;
	}

	const rendered: RenderedTerminalLine[] = [];
	for (let r = 0; r < endIdx; r++) {
		const buf = lines[r];
		// Trim trailing unstyled spaces if any
		let lastNonEmpty = buf.cells.length;
		while (lastNonEmpty > 0 && buf.cells[lastNonEmpty - 1].ch === ' ' && buf.cells[lastNonEmpty - 1].css === '') {
			lastNonEmpty -= 1;
		}

		const spans: RenderedSpan[] = [];
		let plain = '';
		let curCss = '';
		let curText = '';

		for (let c = 0; c < lastNonEmpty; c++) {
			const cell = buf.cells[c];
			plain += cell.ch;
			if (cell.css !== curCss) {
				if (curText) {
					spans.push({ text: curText, css: curCss });
				}
				curCss = cell.css;
				curText = cell.ch;
			} else {
				curText += cell.ch;
			}
		}
		if (curText) {
			spans.push({ text: curText, css: curCss });
		}

		rendered.push({
			lineNumber: r + 1,
			ts: buf.ts,
			text: plain,
			spans
		});
	}

	return rendered;
}
