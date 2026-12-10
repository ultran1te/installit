<script lang="ts">
	import type { FileAccessEvent } from '$lib/types/telemetry';

	interface Props {
		fileAccesses: FileAccessEvent[];
	}

	let { fileAccesses }: Props = $props();

	let pathQuery = $state('');
	let sensitiveOnly = $state(false);
	let opFilter = $state<string>('all');

	const ops = $derived.by(() => {
		const set = new Set<string>();
		for (const f of fileAccesses) set.add(f.op);
		return ['all', ...Array.from(set)];
	});

	const filtered = $derived.by(() => {
		const q = pathQuery.trim().toLowerCase();
		return fileAccesses.filter((ev) => {
			if (sensitiveOnly && !ev.sensitive && !ev.canary_id) return false;
			if (opFilter !== 'all' && ev.op !== opFilter) return false;
			if (q && !ev.path.toLowerCase().includes(q) && !String(ev.pid).includes(q)) return false;
			return true;
		});
	});

	function formatTime(iso: string): string {
		try {
			return new Date(iso).toISOString().slice(11, 23);
		} catch {
			return iso;
		}
	}
</script>

<div class="trace-shell">
	<div class="trace-toolbar">
		<div class="toolbar-left">
			<span class="kicker">Syscalls &amp; file access</span>
			<span class="meta mono tabular">{filtered.length} / {fileAccesses.length}</span>
		</div>

		<div class="toolbar-controls">
			<input
				type="search"
				class="filter-input mono"
				placeholder="Filter path or PID..."
				bind:value={pathQuery}
				aria-label="Filter file access trace"
			/>
			<select class="op-select mono" bind:value={opFilter} aria-label="Filter by operation">
				{#each ops as op (op)}
					<option value={op}>{op === 'all' ? 'All ops' : op}</option>
				{/each}
			</select>
			<label class="tool-check">
				<input type="checkbox" bind:checked={sensitiveOnly} />
				<span>Sensitive / Canary only</span>
			</label>
		</div>
	</div>

	{#if filtered.length === 0}
		<div class="empty-state">
			{fileAccesses.length === 0
				? 'No file access trace events captured.'
				: 'No trace events match filter.'}
		</div>
	{:else}
		<div class="table-wrap">
			<table class="trace-table">
				<thead>
					<tr>
						<th>Time</th>
						<th>PID</th>
						<th>Op</th>
						<th>Path</th>
						<th>Flags</th>
					</tr>
				</thead>
				<tbody>
					{#each filtered as ev (`${ev.seq}-${ev.pid}-${ev.path}`)}
						<tr
							class:row-canary={Boolean(ev.canary_id)}
							class:row-sensitive={ev.sensitive && !ev.canary_id}
						>
							<td class="mono tabular muted col-time">{formatTime(ev.ts)}</td>
							<td class="mono tabular col-pid">{ev.pid}</td>
							<td class="mono op-cell col-op">{ev.op}</td>
							<td class="mono path-cell">{ev.path}</td>
							<td class="col-flags">
								{#if ev.canary_id}
									<span class="tag tag-danger">Canary: {ev.canary_id}</span>
								{:else if ev.sensitive}
									<span class="tag tag-warn">Sensitive</span>
								{:else}
									<span class="muted">Standard</span>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<style>
	.trace-shell {
		display: flex;
		flex-direction: column;
		background: var(--bg-surface);
	}

	.trace-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 8px 20px;
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}

	.toolbar-left,
	.toolbar-controls {
		display: flex;
		align-items: center;
		gap: 10px;
		flex-wrap: wrap;
	}

	.kicker {
		font-size: 11px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
	}

	.meta {
		font-size: 11.5px;
		color: var(--text-muted);
	}

	.filter-input,
	.op-select {
		height: 26px;
		padding: 0 8px;
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-size: 12px;
		color: var(--text-primary);
	}

	.filter-input {
		width: 200px;
	}

	.filter-input::placeholder {
		color: var(--text-muted);
	}

	.tool-check {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		color: var(--text-secondary);
		cursor: pointer;
	}

	.tool-check input {
		accent-color: var(--accent);
	}

	.empty-state {
		padding: 28px 20px;
		color: var(--text-muted);
		font-size: 12.5px;
	}

	.table-wrap {
		overflow-x: auto;
		max-height: 520px;
		overflow-y: auto;
	}

	.trace-table {
		width: 100%;
		border-collapse: collapse;
		font-size: 12px;
	}

	.trace-table th {
		position: sticky;
		top: 0;
		z-index: 1;
		text-align: left;
		padding: 7px 12px;
		font-size: 11px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
		background: var(--bg-elevated);
		border-bottom: 1px solid var(--border-subtle);
		white-space: nowrap;
	}

	.trace-table th:first-child,
	.trace-table td:first-child {
		padding-left: 18px;
		border-left: 2px solid transparent;
	}

	.trace-table th:last-child,
	.trace-table td:last-child {
		padding-right: 20px;
	}

	.trace-table td {
		padding: 7px 12px;
		border-bottom: 1px solid var(--border-subtle);
		vertical-align: middle;
	}

	.trace-table tr:hover td {
		background: var(--bg-elevated);
	}

	.row-canary td:first-child {
		border-left-color: var(--status-danger);
	}

	.row-sensitive td:first-child {
		border-left-color: var(--status-warn);
	}

	.col-time {
		width: 108px;
		white-space: nowrap;
	}

	.col-pid {
		width: 68px;
		white-space: nowrap;
	}

	.col-op {
		width: 78px;
		white-space: nowrap;
	}

	.col-flags {
		width: 160px;
		white-space: nowrap;
	}

	.op-cell {
		color: var(--text-primary);
		font-weight: 500;
	}

	.path-cell {
		color: var(--text-secondary);
		word-break: break-all;
	}

	.muted {
		color: var(--text-muted);
	}
</style>
