import type {
	AlertRaisedEvent,
	AnalysisCompleteEvent,
	BackendMode,
	FileAccessEvent,
	FsDiffEvent,
	NetworkRequestEvent,
	ProcessExecEvent,
	RunErrorEvent,
	RunFinishedEvent,
	RunMode,
	RunRequestPayload,
	RunStartedEvent,
	RunState,
	TelemetryEnvelope,
	TelemetryEventType,
	TerminalChunkEvent
} from '$lib/types/telemetry';

export function createInitialRunState(mode: RunMode, input: string): RunState {
	return {
		runId: `pending_${Date.now()}`,
		status: 'connecting',
		backendSource: 'unknown',
		mode,
		input,
		startedAt: new Date().toISOString(),
		finishedAt: null,
		vm: null,
		limits: null,
		terminalChunks: [],
		processes: [],
		fileAccesses: [],
		networkRequests: [],
		alerts: [],
		fsDiff: null,
		analysis: null,
		finished: null,
		errors: []
	};
}

/**
 * Applies a single parsed SSE telemetry envelope to a RunState object in place
 * (or returns the mutated reference for reactive assignment).
 */
export function applyTelemetryEvent(state: RunState, envelope: TelemetryEnvelope): RunState {
	switch (envelope.type) {
		case 'run.started': {
			const ev = envelope.data as RunStartedEvent;
			state.runId = ev.run_id;
			state.status = 'running';
			state.mode = ev.mode;
			state.input = ev.input;
			state.startedAt = ev.ts;
			state.vm = ev.vm;
			state.limits = ev.limits;
			break;
		}
		case 'terminal.chunk': {
			state.terminalChunks = [...state.terminalChunks, envelope.data as TerminalChunkEvent];
			break;
		}
		case 'process.exec': {
			state.processes = [...state.processes, envelope.data as ProcessExecEvent];
			break;
		}
		case 'file.access': {
			state.fileAccesses = [...state.fileAccesses, envelope.data as FileAccessEvent];
			break;
		}
		case 'network.request': {
			state.networkRequests = [...state.networkRequests, envelope.data as NetworkRequestEvent];
			break;
		}
		case 'alert.raised': {
			const incoming = envelope.data as AlertRaisedEvent;
			const exists = state.alerts.some((a) => a.id === incoming.id && a.seq === incoming.seq);
			if (!exists) {
				state.alerts = [...state.alerts, incoming];
			}
			break;
		}
		case 'fs.diff': {
			state.fsDiff = envelope.data as FsDiffEvent;
			break;
		}
		case 'analysis.complete': {
			const analysis = envelope.data as AnalysisCompleteEvent;
			state.analysis = analysis;
			// Merge any alerts present only in analysis.complete
			if (Array.isArray(analysis.alerts) && analysis.alerts.length > 0) {
				const existingIds = new Set(state.alerts.map((a) => a.id));
				const extras: AlertRaisedEvent[] = analysis.alerts
					.filter((a) => !existingIds.has(a.id))
					.map((a) => ({
						...a,
						seq: analysis.seq,
						ts: analysis.ts
					}));
				if (extras.length > 0) {
					state.alerts = [...state.alerts, ...extras];
				}
			}
			break;
		}
		case 'run.finished': {
			const fin = envelope.data as RunFinishedEvent;
			state.finished = fin;
			state.finishedAt = fin.ts;
			if (state.status !== 'error' && state.status !== 'aborted') {
				state.status = 'completed';
			}
			break;
		}
		case 'run.error': {
			const errEv = envelope.data as RunErrorEvent;
			state.errors = [...state.errors, errEv];
			if (!errEv.recoverable) {
				state.status = 'error';
				state.finishedAt = errEv.ts;
			}
			break;
		}
	}
	return state;
}

const KNOWN_EVENTS = new Set<string>([
	'run.started',
	'terminal.chunk',
	'process.exec',
	'file.access',
	'network.request',
	'alert.raised',
	'fs.diff',
	'analysis.complete',
	'run.finished',
	'run.error'
]);

function parseSseBlock(rawBlock: string): TelemetryEnvelope | null {
	const lines = rawBlock.split(/\r?\n/);
	let eventType = '';
	const dataLines: string[] = [];

	for (const line of lines) {
		if (!line || line.startsWith(':')) continue;
		const colonIdx = line.indexOf(':');
		const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
		let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
		if (value.startsWith(' ')) {
			value = value.slice(1);
		}

		if (field === 'event') {
			eventType = value.trim();
		} else if (field === 'data') {
			dataLines.push(value);
		}
	}

	if (!eventType || dataLines.length === 0 || !KNOWN_EVENTS.has(eventType)) {
		return null;
	}

	try {
		const parsed = JSON.parse(dataLines.join('\n'));
		return {
			type: eventType as TelemetryEventType,
			data: parsed
		} as TelemetryEnvelope;
	} catch {
		return null;
	}
}

export interface StreamRunCallbacks {
	onBackendDetected?: (backend: BackendMode | 'unknown') => void;
	onEvent: (envelope: TelemetryEnvelope) => void;
	onError: (message: string) => void;
	onClose: (aborted: boolean) => void;
}

export interface ActiveSseRun {
	abort: () => void;
	done: Promise<void>;
}

/**
 * Initiates a POST /api/runs request and parses the streaming text/event-stream
 * response via Fetch ReadableStream + TextDecoder.
 */
export function startSseRun(
	payload: RunRequestPayload,
	callbacks: StreamRunCallbacks
): ActiveSseRun {
	const controller = new AbortController();
	let aborted = false;

	const done = (async () => {
		try {
			const response = await fetch('/api/runs', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'text/event-stream'
				},
				body: JSON.stringify(payload),
				signal: controller.signal
			});

			const backendHeader = response.headers.get('X-Installit-Backend');
			if (
				backendHeader === 'synteq' ||
				backendHeader === 'local' ||
				backendHeader === 'simulator'
			) {
				callbacks.onBackendDetected?.(backendHeader);
			} else {
				callbacks.onBackendDetected?.('unknown');
			}

			if (!response.ok) {
				let detail = `HTTP ${response.status}`;
				try {
					const errJson = (await response.json()) as { error?: string; detail?: string };
					detail = [errJson.error, errJson.detail].filter(Boolean).join(' — ') || detail;
				} catch {
					const text = await response.text().catch(() => '');
					if (text) detail = text.slice(0, 300);
				}
				callbacks.onError(detail);
				return;
			}

			if (!response.body) {
				callbacks.onError('Empty response stream from /api/runs');
				return;
			}

			const reader = response.body.getReader();
			const decoder = new TextDecoder('utf-8');
			let buffer = '';

			while (true) {
				const { done: streamDone, value } = await reader.read();
				if (streamDone) break;

				buffer += decoder.decode(value, { stream: true });

				// Split SSE events on blank lines (\n\n or \r\n\r\n)
				let boundaryMatch: RegExpExecArray | null;
				const boundaryRe = /\r?\n\r?\n/;
				while ((boundaryMatch = boundaryRe.exec(buffer)) !== null) {
					const block = buffer.slice(0, boundaryMatch.index);
					buffer = buffer.slice(boundaryMatch.index + boundaryMatch[0].length);
					const envelope = parseSseBlock(block);
					if (envelope) {
						callbacks.onEvent(envelope);
					}
				}
			}

			// Flush trailing buffered block if present
			buffer += decoder.decode();
			if (buffer.trim().length > 0) {
				const trailing = parseSseBlock(buffer);
				if (trailing) {
					callbacks.onEvent(trailing);
				}
			}
		} catch (err) {
			if (controller.signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
				aborted = true;
			} else {
				callbacks.onError(err instanceof Error ? err.message : 'Network error during SSE stream');
			}
		} finally {
			callbacks.onClose(aborted);
		}
	})();

	return {
		abort: () => {
			aborted = true;
			controller.abort();
		},
		done
	};
}
