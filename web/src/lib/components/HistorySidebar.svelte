<script lang="ts">
	import type { SavedRunRecord } from '$lib/types/telemetry';

	interface Props {
		runs: SavedRunRecord[];
		selectedRunId: string | null;
		onSelect: (record: SavedRunRecord) => void;
		onExport: (record: SavedRunRecord) => void;
		onDelete: (runId: string) => void;
		onClearAll: () => void;
		onImport: (file: File) => void;
	}

	let { runs, selectedRunId, onSelect, onExport, onDelete, onClearAll, onImport }: Props = $props();

	function dotTone(verdict: SavedRunRecord['verdict']): string {
		switch (verdict) {
			case 'CLEAN':
				return 'clean';
			case 'LOW_RISK':
				return 'info';
			case 'SUSPICIOUS':
				return 'warn';
			case 'MALICIOUS':
			case 'ERROR':
				return 'danger';
			default:
				return '';
		}
	}

	function formatRelative(iso: string): string {
		const ts = Date.parse(iso);
		if (Number.isNaN(ts)) return '';
		const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
		if (diffSec < 60) return 'Just now';
		const mins = Math.floor(diffSec / 60);
		if (mins < 60) return `${mins}m ago`;
		const hrs = Math.floor(mins / 60);
		if (hrs < 24) return `${hrs}h ago`;
		const days = Math.floor(hrs / 24);
		return `${days}d ago`;
	}

	function handleImportInput(event: Event): void {
		const el = event.currentTarget as HTMLInputElement;
		const file = el.files?.[0];
		if (file) {
			onImport(file);
			el.value = '';
		}
	}
</script>

<aside class="history-rail" aria-label="Inspection history">
	<div class="rail-header">
		<span class="rail-title">History</span>
		<div class="rail-actions">
			<label class="text-action" title="Import run JSON">
				<input type="file" accept=".json,application/json" onchange={handleImportInput} />
				Import
			</label>
			{#if runs.length > 0}
				<button type="button" class="text-action danger" onclick={onClearAll}>Clear</button>
			{/if}
		</div>
	</div>

	{#if runs.length === 0}
		<div class="rail-empty">
			No saved runs. Completed inspections are stored locally in IndexedDB.
		</div>
	{:else}
		<ul class="run-list">
			{#each runs as rec (rec.runId)}
				<li class="run-row" class:selected={selectedRunId === rec.runId}>
					<button type="button" class="row-select" onclick={() => onSelect(rec)}>
						<div class="row-line-1">
							<span class={`status-dot ${dotTone(rec.verdict)}`}></span>
							<span class="row-cmd mono">{rec.input}</span>
						</div>
						<div class="row-line-2">
							<span class="row-time tabular">{formatRelative(rec.savedAt)}</span>
							{#if rec.score !== null}
								<span class="row-score mono tabular">{rec.score}/100</span>
							{:else}
								<span class="row-score mono">{rec.verdict}</span>
							{/if}
						</div>
					</button>
					<div class="row-hover-actions">
						<button
							type="button"
							class="hover-btn"
							title="Export JSON"
							onclick={() => onExport(rec)}
						>
							JSON
						</button>
						<button
							type="button"
							class="hover-btn danger"
							title="Delete run"
							aria-label="Delete run"
							onclick={() => onDelete(rec.runId)}
						>
							×
						</button>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</aside>

<style>
	.history-rail {
		height: 100%;
		display: flex;
		flex-direction: column;
		background: var(--bg-surface);
		overflow: hidden;
	}

	.rail-header {
		height: 40px;
		padding: 0 14px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		border-bottom: 1px solid var(--border-subtle);
		flex-shrink: 0;
	}

	.rail-title {
		font-size: 11px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
	}

	.rail-actions {
		display: flex;
		align-items: center;
		gap: 10px;
	}

	.text-action {
		background: transparent;
		border: none;
		padding: 0;
		font-size: 11.5px;
		color: var(--text-secondary);
		cursor: pointer;
	}

	.text-action input {
		display: none;
	}

	.text-action:hover {
		color: var(--text-primary);
	}

	.text-action.danger:hover {
		color: var(--status-danger);
	}

	.rail-empty {
		padding: 18px 14px;
		font-size: 12px;
		color: var(--text-muted);
		line-height: 1.5;
	}

	.run-list {
		list-style: none;
		margin: 0;
		padding: 0;
		overflow-y: auto;
		flex: 1;
	}

	.run-row {
		position: relative;
		border-bottom: 1px solid var(--border-subtle);
		border-left: 2px solid transparent;
	}

	.run-row:hover {
		background: var(--bg-elevated);
	}

	.run-row.selected {
		background: var(--bg-active);
		border-left-color: var(--accent);
	}

	.row-select {
		width: 100%;
		background: transparent;
		border: none;
		padding: 9px 12px 9px 10px;
		text-align: left;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}

	.row-line-1 {
		display: flex;
		align-items: center;
		gap: 7px;
		min-width: 0;
	}

	.row-cmd {
		font-size: 12px;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		min-width: 0;
	}

	.row-line-2 {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding-left: 13px;
		font-size: 11px;
		color: var(--text-muted);
	}

	.row-hover-actions {
		position: absolute;
		right: 8px;
		bottom: 6px;
		display: none;
		align-items: center;
		gap: 4px;
		background: var(--bg-elevated);
		padding-left: 6px;
	}

	.run-row.selected .row-hover-actions {
		background: var(--bg-active);
	}

	.run-row:hover .row-hover-actions,
	.run-row:focus-within .row-hover-actions {
		display: inline-flex;
	}

	.hover-btn {
		background: var(--bg-surface);
		border: 1px solid var(--border-default);
		border-radius: 3px;
		padding: 1px 5px;
		font-size: 10.5px;
		color: var(--text-secondary);
		line-height: 1.4;
	}

	.hover-btn:hover {
		color: var(--text-primary);
		border-color: var(--border-strong);
	}

	.hover-btn.danger:hover {
		color: var(--status-danger);
		border-color: var(--status-danger-border);
	}
</style>
