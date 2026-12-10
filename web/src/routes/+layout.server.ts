import type { LayoutServerLoad } from './$types';
import { getServerConfig, resolveBackendMode } from '$lib/server/config';

export const load: LayoutServerLoad = async ({ locals }) => {
	const config = getServerConfig();
	const resolved = await resolveBackendMode(config);

	return {
		user: locals.user ?? 'max',
		backendMode: resolved.backendMode
	};
};
