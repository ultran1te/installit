import { json } from '@sveltejs/kit';
import type { RequestHandler } from './$types';
import { getServerConfig, resolveBackendMode } from '$lib/server/config';
import { createSimulatedSseStream } from '$lib/server/simulator';
import type { BackendMode, RunRequestPayload } from '$lib/types/telemetry';

const MAX_COMMAND_LEN = 8_192;
const MAX_SCRIPT_LEN = 262_144; // 256 KiB
const MIN_TIMEOUT_SEC = 5;
const MAX_TIMEOUT_SEC = 300;
const MIN_EGRESS_RPS = 1;
const MAX_EGRESS_RPS = 50;

function sseHeaders(backendMode: BackendMode): Record<string, string> {
	return {
		'Content-Type': 'text/event-stream; charset=utf-8',
		'Cache-Control': 'no-cache, no-transform',
		Connection: 'keep-alive',
		'X-Accel-Buffering': 'no',
		'X-Installit-Backend': backendMode
	};
}

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
	if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
	return Math.max(min, Math.min(max, Math.round(value)));
}

export const POST: RequestHandler = async ({ request }) => {
	let body: RunRequestPayload;
	try {
		body = (await request.json()) as RunRequestPayload;
	} catch {
		return json({ error: 'Invalid JSON request body.' }, { status: 400 });
	}

	const mode = body.mode === 'script' ? 'script' : body.mode === 'command' ? 'command' : null;
	if (!mode) {
		return json({ error: 'Field "mode" must be "command" or "script".' }, { status: 400 });
	}

	const rawInput = mode === 'command' ? body.command : body.script;
	if (typeof rawInput !== 'string' || rawInput.trim().length === 0) {
		return json(
			{ error: `Field "${mode}" must be a non-empty string.` },
			{ status: 400 }
		);
	}

	const maxLen = mode === 'command' ? MAX_COMMAND_LEN : MAX_SCRIPT_LEN;
	if (rawInput.length > maxLen) {
		return json(
			{ error: `Input exceeds maximum allowed size (${maxLen} bytes).` },
			{ status: 413 }
		);
	}

	const timeoutSec = clampInt(body.options?.timeout_sec, 90, MIN_TIMEOUT_SEC, MAX_TIMEOUT_SEC);
	const egressRps = clampInt(body.options?.egress_rps, 5, MIN_EGRESS_RPS, MAX_EGRESS_RPS);
	const allowPnpmScripts = Boolean(body.options?.allow_pnpm_scripts);
	const forceSimulator = Boolean(body.options?.force_simulator);

	const config = getServerConfig();
	const resolved = forceSimulator
		? { backendMode: 'simulator' as BackendMode, targetUrl: null, synteqConfigured: Boolean(config.synteqFunctionUrl) }
		: await resolveBackendMode(config);

	if (resolved.backendMode === 'simulator' || !resolved.targetUrl) {
		const stream = createSimulatedSseStream({
			mode,
			input: rawInput.trim(),
			options: {
				timeout_sec: timeoutSec,
				egress_rps: egressRps,
				allow_pnpm_scripts: allowPnpmScripts,
				force_simulator: forceSimulator
			},
			signal: request.signal
		});
		return new Response(stream, {
			status: 200,
			headers: sseHeaders('simulator')
		});
	}

	// Proxy to Synteq Function or local Python sandbox supervisor
	const upstreamHeaders: Record<string, string> = {
		'Content-Type': 'application/json',
		Accept: 'text/event-stream'
	};
	if (resolved.backendMode === 'synteq' && config.synteqApiKey) {
		upstreamHeaders['Authorization'] = `Bearer ${config.synteqApiKey}`;
	}
	if (config.sandboxToken) {
		upstreamHeaders['X-Sandbox-Token'] = config.sandboxToken;
	}

	const upstreamPayload = {
		mode,
		...(mode === 'command' ? { command: rawInput.trim() } : { script: rawInput }),
		timeout_sec: timeoutSec,
		egress_rps: egressRps,
		allow_pnpm_scripts: allowPnpmScripts
	};

	try {
		const upstreamRes = await fetch(`${resolved.targetUrl}/run`, {
			method: 'POST',
			headers: upstreamHeaders,
			body: JSON.stringify(upstreamPayload),
			signal: request.signal
		});

		if (!upstreamRes.ok || !upstreamRes.body) {
			const detail = await upstreamRes.text().catch(() => '');
			return json(
				{
					error: `Sandbox upstream returned HTTP ${upstreamRes.status}`,
					detail: detail.slice(0, 500)
				},
				{ status: 502 }
			);
		}

		// Stream upstream SSE directly without buffering
		return new Response(upstreamRes.body, {
			status: 200,
			headers: sseHeaders(resolved.backendMode)
		});
	} catch (err) {
		const message = err instanceof Error ? err.message : 'Failed to connect to sandbox backend';
		return json(
			{
				error: 'Failed to reach sandbox backend.',
				detail: message
			},
			{ status: 502 }
		);
	}
};
