<script lang="ts">
	import type { SavedRunRecord } from '$lib/types/telemetry';

	interface Props {
		runs: SavedRunRecord[];
		selectedRunId: string | null;
		isNewView: boolean;
		disabled?: boolean;
		onNewInspection: () => void;
		onSelect: (record: SavedRunRecord) => void;
		onExport: (record: SavedRunRecord) => void;
		onDelete: (runId: string) => void;
		onClearAll: () => void;
		onImport: (file: File) => void;
	}

	let {
		runs,
		selectedRunId,
		isNewView,
		disabled = false,
		onNewInspection,
		onSelect,
		onExport,
		onDelete,
		onClearAll,
		onImport
	}: Props = $props();

	function toneFor(verdict: SavedRunRecord['verdict']): 'clean' | 'info' | 'warn' | 'danger' | '' {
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
	<div class="rail-top">
		<button
			type="button"
			class="new-btn"
			class:active={isNewView}
			{disabled}
			onclick={onNewInspection}
		>
			<svg width="13" height="13" viewBox="0 0 13 13" fill="none" aria-hidden="true">
				<path
					d="M6.5 2V11M2 6.5H11"
					stroke="currentColor"
					stroke-width="1.6"
					stroke-linecap="round"
				/>
			</svg>
			<span>New inspection</span>
		</button>
	</div>

	<div class="rail-section-label">
		<span>Recent</span>
		{#if runs.length > 0}
			<span class="rail-count mono tabular">{runs.length}</span>
		{/if}
	</div>

	<div class="rail-scroll">
		{#if runs.length === 0}
			<div class="rail-empty">
				Completed inspections are saved locally in your browser.
			</div>
		{:else}
			<ul class="run-list">
				{#each runs as rec (rec.runId)}
					{@const isSelected = !isNewView && selectedRunId === rec.runId}
					{@const tone = toneFor(rec.verdict)}
					<li class="run-row" class:selected={isSelected}>
						<button
							type="button"
							class="row-select"
							{disabled}
							onclick={() => onSelect(rec)}
						>
							<div class="row-line-1">
								<span class={`status-dot ${tone}`}></span>
								<span class="row-cmd mono">{rec.input}</span>
							</div>
							<div class="row-line-2">
								<span class="row-time tabular">{formatRelative(rec.savedAt)}</span>
								{#if rec.score !== null}
									<span class={`row-score mono tabular ${tone ? `score-${tone}` : ''}`}>
										{rec.score}/100
									</span>
								{:else}
									<span class="row-score mono">{rec.verdict.toLowerCase()}</span>
								{/if}
							</div>
						</button>

						<div class="row-hover-actions">
							<button
								type="button"
								class="hover-btn"
								title="Export run JSON"
								onclick={() => onExport(rec)}
							>
								Export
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
	</div>

	<div class="rail-footer">
		<label class="footer-action" title="Import a previously exported run JSON">
			<input type="file" accept=".json,application/json" onchange={handleImportInput} />
			Import JSON
		</label>
		{#if runs.length > 0}
			<button type="button" class="footer-action danger" {disabled} onclick={onClearAll}>
				Clear
			</button>
		{/if}
	</div>
</aside>

<style>
	.history-rail {
		height: 100%;
		display: flex;
		flex-direction: column;
		background: var(--bg-chrome);
		overflow: hidden;
	}

	.rail-top {
		padding: 14px 12px 12px;
		flex-shrink: 0;
	}

	.new-btn {
		width: 100%;
		height: 36px;
		padding: 0 12px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 7px;
		border-radius: var(--radius-md);
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		box-shadow: var(--card-specular);
		font-size: 13px;
		font-weight: 500;
		color: var(--text-primary);
		transition:
			background-color 0.14s ease,
			border-color 0.14s ease;
	}

	.new-btn:hover:not(:disabled) {
		background: var(--bg-active);
		border-color: var(--border-strong);
	}

	.new-btn.active {
		background: var(--cta-bg);
		border-color: var(--cta-bg);
		color: var(--cta-text);
		font-weight: 600;
	}

	.new-btn.active:hover:not(:disabled) {
		background: var(--cta-hover);
	}

	.rail-section-label {
		padding: 8px 14px 8px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--text-muted);
		flex-shrink: 0;
	}

	.rail-count {
		font-size: 11px;
		color: var(--text-muted);
	}

	.rail-scroll {
		flex: 1;
		min-height: 0;
		overflow-y: auto;
		padding: 0 8px 12px;
	}

	.rail-empty {
		padding: 12px 8px;
		font-size: 12px;
		color: var(--text-muted);
		line-height: 1.55;
	}

	.run-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 3px;
	}

	.run-row {
		position: relative;
		border-radius: var(--radius-md);
		border: 1px solid transparent;
		transition:
			background-color 0.12s ease,
			border-color 0.12s ease;
	}

	.run-row:hover {
		background: var(--bg-surface);
	}

	.run-row.selected {
		background: var(--bg-elevated);
		border-color: var(--border-subtle);
		box-shadow: var(--card-specular);
	}

	.row-select {
		width: 100%;
		background: transparent;
		border: none;
		padding: 9px 10px;
		text-align: left;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}

	.row-line-1 {
		display: flex;
		align-items: center;
		gap: 8px;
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
		padding-left: 15px;
		font-size: 11px;
		color: var(--text-muted);
	}

	.row-score {
		font-size: 11px;
		font-weight: 500;
	}

	.score-clean {
		color: var(--viz-emerald);
	}

	.score-info {
		color: var(--viz-blue);
	}

	.score-warn {
		color: var(--viz-amber);
	}

	.score-danger {
		color: var(--viz-rose);
	}

	.row-hover-actions {
		position: absolute;
		right: 6px;
		bottom: 6px;
		display: none;
		align-items: center;
		gap: 4px;
		background: var(--bg-surface);
		padding-left: 6px;
	}

	.run-row.selected .row-hover-actions {
		background: var(--bg-elevated);
	}

	.run-row:hover .row-hover-actions,
	.run-row:focus-within .row-hover-actions {
		display: inline-flex;
	}

	.hover-btn {
		background: var(--bg-track);
		border: 1px solid var(--border-default);
		border-radius: 5px;
		padding: 1px 7px;
		font-size: 11px;
		color: var(--text-secondary);
		line-height: 1.45;
	}

	.hover-btn:hover {
		color: var(--text-primary);
		border-color: var(--border-strong);
	}

	.hover-btn.danger:hover {
		color: var(--viz-rose);
		border-color: var(--viz-rose-border);
	}

	.rail-footer {
		padding: 12px 14px;
		border-top: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		flex-shrink: 0;
	}

	.footer-action {
		background: transparent;
		border: none;
		padding: 0;
		font-size: 12px;
		color: var(--text-muted);
		cursor: pointer;
	}

	.footer-action input {
		display: none;
	}

	.footer-action:hover:not(:disabled) {
		color: var(--text-primary);
	}

	.footer-action.danger:hover:not(:disabled) {
		color: var(--viz-rose);
	}
</style>
