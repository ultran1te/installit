import { json } from '@sveltejs/kit';
import type { RequestHandler } from './$types';
import { getServerConfig, resolveBackendMode } from '$lib/server/config';
import type { HealthResponse } from '$lib/types/telemetry';

export const GET: RequestHandler = async () => {
	const config = getServerConfig();
	const resolved = await resolveBackendMode(config);

	const payload: HealthResponse = {
		status: 'ok',
		service: 'installit.mowalker.ai',
		backend_mode: resolved.backendMode,
		synteq_configured: resolved.synteqConfigured
	};

	return json(payload, {
		headers: {
			'Cache-Control': 'no-store'
		}
	});
};
