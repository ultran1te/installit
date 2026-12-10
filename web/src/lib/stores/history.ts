import type { RunState, SavedRunRecord } from '$lib/types/telemetry';

const DB_NAME = 'installit_mowalker_db';
const DB_VERSION = 1;
const STORE_NAME = 'runs';
const LOCAL_STORAGE_KEY = 'installit_mowalker_runs_v1';
const MAX_STORED_RUNS = 100;

function isBrowser(): boolean {
	return typeof window !== 'undefined';
}

function hasIndexedDb(): boolean {
	return isBrowser() && typeof window.indexedDB !== 'undefined';
}

function openDb(): Promise<IDBDatabase> {
	return new Promise((resolve, reject) => {
		const request = window.indexedDB.open(DB_NAME, DB_VERSION);

		request.onupgradeneeded = () => {
			const db = request.result;
			if (!db.objectStoreNames.contains(STORE_NAME)) {
				const store = db.createObjectStore(STORE_NAME, { keyPath: 'runId' });
				store.createIndex('savedAt', 'savedAt', { unique: false });
			}
		};

		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error ?? new Error('Failed to open IndexedDB'));
	});
}

function readLocalFallback(): SavedRunRecord[] {
	if (!isBrowser()) return [];
	try {
		const raw = window.localStorage.getItem(LOCAL_STORAGE_KEY);
		if (!raw) return [];
		const parsed = JSON.parse(raw);
		return Array.isArray(parsed) ? (parsed as SavedRunRecord[]) : [];
	} catch {
		return [];
	}
}

function writeLocalFallback(records: SavedRunRecord[]): void {
	if (!isBrowser()) return;
	try {
		const trimmed = records.slice(0, MAX_STORED_RUNS);
		window.localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(trimmed));
	} catch {
		// Ignore quota errors in fallback mode
	}
}

function sortBySavedAtDesc(records: SavedRunRecord[]): SavedRunRecord[] {
	return [...records].sort((a, b) => (b.savedAt > a.savedAt ? 1 : b.savedAt < a.savedAt ? -1 : 0));
}

/**
 * Unwraps Svelte 5 $state Proxies into plain JSON-cloneable objects so
 * IndexedDB store.put() never throws DataCloneError.
 */
function toPlainClone<T>(value: T): T {
	return JSON.parse(JSON.stringify(value)) as T;
}

export function buildSavedRunRecord(state: RunState): SavedRunRecord {
	const plainState = toPlainClone(state);
	const verdict = plainState.analysis
		? plainState.analysis.verdict
		: plainState.status === 'aborted'
			? 'ABORTED'
			: 'ERROR';

	return {
		runId: plainState.runId,
		savedAt: plainState.finishedAt ?? new Date().toISOString(),
		mode: plainState.mode,
		input: plainState.input,
		verdict,
		score: plainState.analysis?.score ?? null,
		durationMs: plainState.finished?.duration_ms ?? null,
		backendSource: plainState.backendSource,
		state: plainState
	};
}

export async function listRuns(): Promise<SavedRunRecord[]> {
	if (!isBrowser()) return [];

	if (!hasIndexedDb()) {
		return sortBySavedAtDesc(readLocalFallback());
	}

	try {
		const db = await openDb();
		return await new Promise<SavedRunRecord[]>((resolve, reject) => {
			const tx = db.transaction(STORE_NAME, 'readonly');
			const store = tx.objectStore(STORE_NAME);
			const req = store.getAll();
			req.onsuccess = () => resolve(sortBySavedAtDesc((req.result as SavedRunRecord[]) ?? []));
			req.onerror = () => reject(req.error ?? new Error('Failed to read runs'));
			tx.oncomplete = () => db.close();
		});
	} catch {
		return sortBySavedAtDesc(readLocalFallback());
	}
}

export async function saveRun(record: SavedRunRecord): Promise<void> {
	if (!isBrowser()) return;
	const plainRecord = toPlainClone(record);

	if (!hasIndexedDb()) {
		const existing = readLocalFallback().filter((r) => r.runId !== plainRecord.runId);
		writeLocalFallback(sortBySavedAtDesc([plainRecord, ...existing]));
		return;
	}

	try {
		const db = await openDb();
		await new Promise<void>((resolve, reject) => {
			const tx = db.transaction(STORE_NAME, 'readwrite');
			const store = tx.objectStore(STORE_NAME);
			store.put(plainRecord);
			tx.oncomplete = () => {
				db.close();
				resolve();
			};
			tx.onerror = () => {
				db.close();
				reject(tx.error ?? new Error('Failed to save run'));
			};
		});
	} catch {
		const existing = readLocalFallback().filter((r) => r.runId !== plainRecord.runId);
		writeLocalFallback(sortBySavedAtDesc([plainRecord, ...existing]));
	}
}

export async function deleteRun(runId: string): Promise<void> {
	if (!isBrowser()) return;

	if (!hasIndexedDb()) {
		const existing = readLocalFallback().filter((r) => r.runId !== runId);
		writeLocalFallback(existing);
		return;
	}

	try {
		const db = await openDb();
		await new Promise<void>((resolve, reject) => {
			const tx = db.transaction(STORE_NAME, 'readwrite');
			tx.objectStore(STORE_NAME).delete(runId);
			tx.oncomplete = () => {
				db.close();
				resolve();
			};
			tx.onerror = () => {
				db.close();
				reject(tx.error ?? new Error('Failed to delete run'));
			};
		});
	} catch {
		const existing = readLocalFallback().filter((r) => r.runId !== runId);
		writeLocalFallback(existing);
	}
}

export async function clearAll(): Promise<void> {
	if (!isBrowser()) return;

	if (!hasIndexedDb()) {
		window.localStorage.removeItem(LOCAL_STORAGE_KEY);
		return;
	}

	try {
		const db = await openDb();
		await new Promise<void>((resolve, reject) => {
			const tx = db.transaction(STORE_NAME, 'readwrite');
			tx.objectStore(STORE_NAME).clear();
			tx.oncomplete = () => {
				db.close();
				resolve();
			};
			tx.onerror = () => {
				db.close();
				reject(tx.error ?? new Error('Failed to clear runs'));
			};
		});
	} catch {
		window.localStorage.removeItem(LOCAL_STORAGE_KEY);
	}
}

export function exportRunJson(record: SavedRunRecord): string {
	return JSON.stringify(record, null, 2);
}

export function triggerRunDownload(record: SavedRunRecord): void {
	if (!isBrowser()) return;
	const jsonStr = exportRunJson(record);
	const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8' });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = `installit-${record.runId}.json`;
	document.body.appendChild(a);
	a.click();
	a.remove();
	URL.revokeObjectURL(url);
}

export function importRunJson(jsonText: string): SavedRunRecord {
	const parsed = JSON.parse(jsonText) as Partial<SavedRunRecord>;
	if (
		!parsed ||
		typeof parsed !== 'object' ||
		typeof parsed.runId !== 'string' ||
		!parsed.state ||
		typeof parsed.state !== 'object' ||
		typeof parsed.input !== 'string'
	) {
		throw new Error('Invalid installit run JSON format.');
	}

	const record: SavedRunRecord = {
		runId: parsed.runId,
		savedAt: typeof parsed.savedAt === 'string' ? parsed.savedAt : new Date().toISOString(),
		mode: parsed.mode === 'script' ? 'script' : 'command',
		input: parsed.input,
		verdict: parsed.verdict ?? parsed.state.analysis?.verdict ?? 'CLEAN',
		score: typeof parsed.score === 'number' ? parsed.score : (parsed.state.analysis?.score ?? null),
		durationMs:
			typeof parsed.durationMs === 'number'
				? parsed.durationMs
				: (parsed.state.finished?.duration_ms ?? null),
		backendSource: parsed.backendSource ?? parsed.state.backendSource ?? 'unknown',
		state: parsed.state as RunState
	};

	return record;
}
