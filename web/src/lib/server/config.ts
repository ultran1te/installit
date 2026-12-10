import { env } from '$env/dynamic/private';
import type { BackendMode } from '$lib/types/telemetry';

export interface ServerConfig {
	basicAuthUser: string;
	basicAuthPass: string;
	synteqFunctionUrl: string;
	synteqApiKey: string;
	sandboxToken: string;
	localSandboxUrl: string;
}

function cleanUrl(raw: string | undefined): string {
	return (raw ?? '').trim().replace(/\/+$/, '');
}

export function getServerConfig(): ServerConfig {
	return {
		basicAuthUser: env.BASIC_AUTH_USER?.trim() || 'max',
		basicAuthPass: env.BASIC_AUTH_PASS || 'maxmaxmax',
		synteqFunctionUrl: cleanUrl(env.SYNTEQ_FUNCTION_URL),
		synteqApiKey: (env.SYNTEQ_API_KEY ?? '').trim(),
		sandboxToken: (env.SANDBOX_TOKEN ?? '').trim(),
		localSandboxUrl: cleanUrl(env.LOCAL_SANDBOX_URL)
	};
}

export async function isLocalSandboxReachable(localUrl: string): Promise<boolean> {
	if (!localUrl) return false;
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), 900);
	try {
		const res = await fetch(`${localUrl}/health`, {
			method: 'GET',
			signal: controller.signal
		});
		return res.ok;
	} catch {
		return false;
	} finally {
		clearTimeout(timer);
	}
}

export async function resolveBackendMode(config: ServerConfig): Promise<{
	backendMode: BackendMode;
	targetUrl: string | null;
	synteqConfigured: boolean;
}> {
	const synteqConfigured = Boolean(config.synteqFunctionUrl);
	if (synteqConfigured) {
		return {
			backendMode: 'synteq',
			targetUrl: config.synteqFunctionUrl,
			synteqConfigured: true
		};
	}

	if (config.localSandboxUrl && (await isLocalSandboxReachable(config.localSandboxUrl))) {
		return {
			backendMode: 'local',
			targetUrl: config.localSandboxUrl,
			synteqConfigured: false
		};
	}

	return {
		backendMode: 'simulator',
		targetUrl: null,
		synteqConfigured: false
	};
}
