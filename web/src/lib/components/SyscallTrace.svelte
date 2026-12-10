<script lang="ts">
	import type { FileAccessEvent } from '$lib/types/telemetry';

	interface Props {
		fileAccesses: FileAccessEvent[];
		embedded?: boolean;
		expanded?: boolean;
		onExpand?: () => void;
	}

	let { fileAccesses, embedded = false, expanded = false, onExpand }: Props = $props();

	let pathQuery = $state('');
	let sensitiveOnly = $state(false);
	let opFilter = $state<string>('all');

	const canaryCount = $derived(fileAccesses.filter((e) => Boolean(e.canary_id)).length);
	const sensitiveCount = $derived(
		fileAccesses.filter((e) => e.sensitive || Boolean(e.canary_id)).length
	);

	const ops = $derived.by(() => {
		const set = new Set<string>();
		for (const f of fileAccesses) set.add(f.op);
		return ['all', ...Array.from(set)];
	});

	const effectiveOpFilter = $derived(ops.includes(opFilter) ? opFilter : 'all');

	$effect(() => {
		if (!ops.includes(opFilter)) {
			opFilter = 'all';
		}
	});

	const filtered = $derived.by(() => {
		const q = pathQuery.trim().toLowerCase();
		return fileAccesses.filter((ev) => {
			if (sensitiveOnly && !ev.sensitive && !ev.canary_id) return false;
			if (effectiveOpFilter !== 'all' && ev.op !== effectiveOpFilter) return false;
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

<div class="trace-wrap" class:is-expanded={expanded} class:is-embedded={embedded}>
	{#if !embedded}
		<div class="obs-card-head">
			<div class="obs-card-title-group">
				<span class="obs-card-icon" aria-hidden="true">
					<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
						<path
							d="M2.25 4.25H12.75M2.25 7.5H9.25M2.25 10.75H6.5"
							stroke="currentColor"
							stroke-width="1.25"
							stroke-linecap="round"
						/>
						<circle cx="11.25" cy="10.25" r="2.25" stroke="currentColor" stroke-width="1.2" />
					</svg>
				</span>
				<h3 class="obs-card-title">Syscall &amp; file audit</h3>
				<span class="obs-card-count tabular">{filtered.length} / {fileAccesses.length}</span>
				{#if canaryCount > 0}
					<span class="pill-badge pill-danger">{canaryCount} canary</span>
				{/if}
				{#if sensitiveCount > canaryCount}
					<span class="pill-badge pill-violet">{sensitiveCount - canaryCount} sensitive</span>
				{/if}
			</div>

			<div class="obs-card-actions">
				{#if onExpand && !expanded}
					<button type="button" class="icon-pill-btn" onclick={onExpand}>Expand</button>
				{/if}
			</div>
		</div>
	{/if}

	<div class="trace-toolbar">
		<input
			type="search"
			class="filter-input mono"
			placeholder="Filter path or PID…"
			bind:value={pathQuery}
			aria-label="Filter file access trace"
		/>
		<select class="op-select mono" bind:value={opFilter} aria-label="Filter by operation">
			{#each ops as op (op)}
				<option value={op}>{op === 'all' ? 'All ops' : op}</option>
			{/each}
		</select>
		<div class="seg-track" role="group" aria-label="Sensitivity filter">
			<button
				type="button"
				class="mt-btn"
				class:active={!sensitiveOnly}
				onclick={() => (sensitiveOnly = false)}
			>
				All
			</button>
			<button
				type="button"
				class="mt-btn"
				class:active={sensitiveOnly}
				onclick={() => (sensitiveOnly = true)}
			>
				Sensitive
			</button>
		</div>
		{#if embedded && onExpand}
			<button type="button" class="icon-pill-btn expand-push" onclick={onExpand}>Expand</button>
		{/if}
	</div>

	{#if filtered.length === 0}
		<div class="empty-well">
			{fileAccesses.length === 0
				? 'No sensitive file accesses or canary reads captured.'
				: 'No syscall events match the active filter.'}
		</div>
	{:else}
		<div class="table-scroll">
			<table class="trace-table">
				<thead>
					<tr>
						<th>Time</th>
						<th>PID</th>
						<th>Op</th>
						<th>Path</th>
						<th>Status</th>
					</tr>
				</thead>
				<tbody>
					{#each filtered as ev (`${ev.seq}-${ev.pid}-${ev.path}`)}
						<tr
							class:row-canary={Boolean(ev.canary_id)}
							class:row-sensitive={ev.sensitive && !ev.canary_id}
						>
							<td class="mono tabular muted col-time">{formatTime(ev.ts)}</td>
							<td class="mono tabular col-pid">
								<span class="pid-chip">{ev.pid}</span>
							</td>
							<td class="mono col-op">
								<span class="op-pill">{ev.op}</span>
							</td>
							<td class="mono path-cell">{ev.path}</td>
							<td class="col-flags">
								{#if ev.canary_id}
									<span class="pill-badge pill-danger">{ev.canary_id}</span>
								{:else if ev.sensitive}
									<span class="pill-badge pill-violet">Sensitive</span>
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
	.trace-wrap {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}

	.trace-toolbar {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
		padding: 10px 16px;
		border-bottom: 1px solid var(--border-hairline);
		background: var(--bg-track);
		flex-shrink: 0;
	}

	.filter-input,
	.op-select {
		height: 28px;
		padding: 0 10px;
		background: var(--bg-well);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: 12px;
		color: var(--text-primary);
	}

	.filter-input {
		width: 190px;
	}

	.filter-input::placeholder {
		color: var(--text-muted);
	}

	.mt-btn {
		border: none;
		background: transparent;
		padding: 3px 9px;
		border-radius: 5px;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--text-muted);
	}

	.mt-btn:hover {
		color: var(--text-primary);
	}

	.mt-btn.active {
		background: var(--bg-active);
		color: var(--text-primary);
	}

	.expand-push {
		margin-left: auto;
	}

	.empty-well {
		padding: 32px 20px;
		color: var(--text-muted);
		font-size: 13px;
	}

	.table-scroll {
		overflow: auto;
		flex: 1;
		min-height: 0;
		max-height: 410px;
	}

	.is-expanded .table-scroll {
		max-height: none;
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
		padding: 9px 14px;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--text-muted);
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-hairline);
		white-space: nowrap;
	}

	.trace-table td {
		padding: 10px 14px;
		border-bottom: 1px solid var(--border-hairline);
		vertical-align: middle;
	}

	.trace-table tr:hover td {
		background: var(--bg-elevated);
	}

	.row-canary td:first-child {
		border-left: 2px solid var(--viz-rose);
	}

	.row-sensitive td:first-child {
		border-left: 2px solid var(--viz-violet);
	}

	.col-time {
		width: 106px;
		white-space: nowrap;
	}

	.col-pid {
		width: 72px;
		white-space: nowrap;
	}

	.col-op {
		width: 84px;
		white-space: nowrap;
	}

	.col-flags {
		width: 150px;
		white-space: nowrap;
	}

	.pid-chip {
		font-size: 11px;
		padding: 1px 6px;
		border-radius: 5px;
		background: var(--viz-blue-bg);
		color: var(--viz-blue);
	}

	.op-pill {
		font-size: 11px;
		padding: 2px 7px;
		border-radius: 5px;
		background: var(--bg-track);
		border: 1px solid var(--border-subtle);
		color: var(--text-primary);
	}

	.path-cell {
		color: var(--text-primary);
		word-break: break-all;
	}

	.muted {
		color: var(--text-muted);
	}
</style>
