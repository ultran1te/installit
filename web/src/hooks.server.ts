import type { Handle } from '@sveltejs/kit';
import { createHash, timingSafeEqual } from 'node:crypto';
import { getServerConfig } from '$lib/server/config';

const SECURITY_HEADERS: Record<string, string> = {
	'X-Frame-Options': 'DENY',
	'X-Content-Type-Options': 'nosniff',
	'Referrer-Policy': 'no-referrer'
};

/**
 * Constant-time UTF-8 string comparison using SHA-256 digests + timingSafeEqual.
 * Avoids length-oracle leaks and RangeError when input lengths differ.
 */
function safeEqualUtf8(a: string, b: string): boolean {
	const bufA = createHash('sha256').update(Buffer.from(a, 'utf8')).digest();
	const bufB = createHash('sha256').update(Buffer.from(b, 'utf8')).digest();
	return timingSafeEqual(bufA, bufB);
}

function applySecurityHeaders(response: Response): Response {
	for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
		if (!response.headers.has(key)) {
			response.headers.set(key, value);
		}
	}
	return response;
}

function unauthorizedResponse(): Response {
	return new Response('Unauthorized', {
		status: 401,
		headers: {
			'WWW-Authenticate': 'Basic realm="installit.mowalker.ai", charset="UTF-8"',
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'no-store',
			...SECURITY_HEADERS
		}
	});
}

function parseBasicAuth(header: string | null): { user: string; pass: string } | null {
	if (!header || !header.startsWith('Basic ')) {
		return null;
	}
	const encoded = header.slice(6).trim();
	if (!encoded) return null;

	try {
		const decoded = Buffer.from(encoded, 'base64').toString('utf8');
		const colonIdx = decoded.indexOf(':');
		if (colonIdx === -1) return null;
		return {
			user: decoded.slice(0, colonIdx),
			pass: decoded.slice(colonIdx + 1)
		};
	} catch {
		return null;
	}
}

const PUBLIC_HEALTH_PATHS = new Set([
	'/api/health',
	'/_synteq/healthz',
	'/_synteq/health',
	'/_synteq/readyz',
	'/health',
	'/healthz'
]);

export const handle: Handle = async ({ event, resolve }) => {
	// Health endpoints are intentionally unauthenticated for Synteq readiness probes
	if (PUBLIC_HEALTH_PATHS.has(event.url.pathname)) {
		if (event.url.pathname !== '/api/health') {
			return applySecurityHeaders(
				new Response(JSON.stringify({ status: 'ok', service: 'installit.mowalker.ai' }), {
					status: 200,
					headers: {
						'Content-Type': 'application/json; charset=utf-8',
						'Cache-Control': 'no-store'
					}
				})
			);
		}
		const response = await resolve(event);
		return applySecurityHeaders(response);
	}

	const config = getServerConfig();
	const creds = parseBasicAuth(event.request.headers.get('authorization'));

	if (!creds) {
		return unauthorizedResponse();
	}

	const userMatch = safeEqualUtf8(creds.user, config.basicAuthUser);
	const passMatch = safeEqualUtf8(creds.pass, config.basicAuthPass);

	if (!userMatch || !passMatch) {
		return unauthorizedResponse();
	}

	event.locals.user = config.basicAuthUser;

	const response = await resolve(event);
	return applySecurityHeaders(response);
};
