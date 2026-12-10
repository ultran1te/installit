<script lang="ts">
	import type { ProcessExecEvent } from '$lib/types/telemetry';

	interface Props {
		processes: ProcessExecEvent[];
	}

	interface TreeRow {
		key: string;
		proc: ProcessExecEvent;
		depth: number;
		flagged: boolean;
	}

	let { processes }: Props = $props();

	let selectedKey = $state<string | null>(null);

	function isSuspiciousProc(proc: ProcessExecEvent): boolean {
		const cmd = proc.argv.join(' ').toLowerCase();
		return (
			proc.binary.includes('installit-shims') ||
			cmd.includes('base64') ||
			cmd.includes('sudo') ||
			cmd.includes('systemctl') ||
			cmd.includes('--daemon')
		);
	}

	const treeRows = $derived.by<TreeRow[]>(() => {
		if (processes.length === 0) return [];

		const byPid = new Map<number, ProcessExecEvent>();
		const childrenMap = new Map<number, ProcessExecEvent[]>();
		const roots: ProcessExecEvent[] = [];

		for (const proc of processes) {
			byPid.set(proc.pid, proc);
		}

		for (const proc of processes) {
			if (proc.ppid !== proc.pid && byPid.has(proc.ppid)) {
				const list = childrenMap.get(proc.ppid) ?? [];
				list.push(proc);
				childrenMap.set(proc.ppid, list);
			} else {
				roots.push(proc);
			}
		}

		const rows: TreeRow[] = [];
		const visited = new Set<string>();

		function walk(proc: ProcessExecEvent, depth: number): void {
			const key = `${proc.pid}-${proc.seq}`;
			if (visited.has(key)) return;
			visited.add(key);
			rows.push({
				key,
				proc,
				depth,
				flagged: isSuspiciousProc(proc)
			});
			const kids = childrenMap.get(proc.pid) ?? [];
			for (const kid of kids) {
				walk(kid, Math.min(depth + 1, 8));
			}
		}

		for (const root of roots) {
			walk(root, 0);
		}

		return rows;
	});

	const selectedRow = $derived.by<TreeRow | null>(() => {
		if (treeRows.length === 0) return null;
		if (selectedKey) {
			const match = treeRows.find((r) => r.key === selectedKey);
			if (match) return match;
		}
		return treeRows[0];
	});
</script>

<div class="proc-shell">
	<div class="proc-toolbar">
		<span class="kicker">Process execution tree (execve)</span>
		<span class="meta mono tabular">{processes.length} processes</span>
	</div>

	{#if treeRows.length === 0}
		<div class="empty-state">No process exec events captured.</div>
	{:else}
		<div class="table-wrap">
			<table class="proc-table">
				<thead>
					<tr>
						<th class="col-num">PID</th>
						<th class="col-num">PPID</th>
						<th class="col-num">UID</th>
						<th>Binary &amp; Arguments</th>
						<th class="col-flag">Status</th>
					</tr>
				</thead>
				<tbody>
					{#each treeRows as row (row.key)}
						<tr
							class="proc-row"
							class:selected={selectedRow?.key === row.key}
							class:flagged={row.flagged}
							onclick={() => (selectedKey = row.key)}
						>
							<td class="mono tabular col-num">{row.proc.pid}</td>
							<td class="mono tabular col-num muted">{row.proc.ppid}</td>
							<td class="mono tabular col-num muted">{row.proc.uid}</td>
							<td class="mono cmd-cell">
								<div class="tree-node" style={`padding-left: ${row.depth * 18}px`}>
									{#if row.depth > 0}
										<span class="connector" aria-hidden="true"></span>
									{/if}
									<span class="binary">{row.proc.binary}</span>
									<span class="argv">{row.proc.argv.join(' ')}</span>
								</div>
							</td>
							<td class="col-flag">
								{#if row.flagged}
									<span class="tag tag-warn">Flagged</span>
								{:else}
									<span class="muted">Normal</span>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		{#if selectedRow}
			<div class="inspector-footer">
				<div class="inspector-row">
					<span class="ins-label">Binary</span>
					<code class="ins-val mono">{selectedRow.proc.binary}</code>
					<span class="ins-sep">·</span>
					<span class="ins-label">CWD</span>
					<code class="ins-val mono">{selectedRow.proc.cwd}</code>
					<span class="ins-sep">·</span>
					<span class="ins-label">PID / PPID / UID</span>
					<code class="ins-val mono tabular">
						{selectedRow.proc.pid} / {selectedRow.proc.ppid} / {selectedRow.proc.uid}
					</code>
				</div>
				<div class="inspector-argv mono">{selectedRow.proc.argv.join(' ')}</div>
			</div>
		{/if}
	{/if}
</div>

<style>
	.proc-shell {
		display: flex;
		flex-direction: column;
		background: var(--bg-surface);
	}

	.proc-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 8px 20px;
		border-bottom: 1px solid var(--border-subtle);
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

	.empty-state {
		padding: 28px 20px;
		color: var(--text-muted);
		font-size: 12.5px;
	}

	.table-wrap {
		overflow-x: auto;
		max-height: 440px;
		overflow-y: auto;
	}

	.proc-table {
		width: 100%;
		border-collapse: collapse;
		font-size: 12px;
	}

	.proc-table th {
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

	.proc-table th:first-child,
	.proc-table td:first-child {
		padding-left: 18px;
		border-left: 2px solid transparent;
	}

	.proc-table th:last-child,
	.proc-table td:last-child {
		padding-right: 20px;
	}

	.proc-row {
		cursor: pointer;
		border-bottom: 1px solid var(--border-subtle);
	}

	.proc-row:hover {
		background: var(--bg-elevated);
	}

	.proc-row.selected {
		background: var(--bg-active);
	}

	.proc-row.flagged td:first-child {
		border-left-color: var(--status-warn);
	}

	.proc-table td {
		padding: 7px 12px;
		vertical-align: middle;
	}

	.col-num {
		width: 68px;
		white-space: nowrap;
	}

	.col-flag {
		width: 96px;
		white-space: nowrap;
		text-align: right;
	}

	.cmd-cell {
		max-width: 680px;
	}

	.tree-node {
		position: relative;
		display: flex;
		align-items: center;
		gap: 10px;
		min-width: 0;
	}

	.connector {
		display: inline-block;
		width: 10px;
		height: 12px;
		border-left: 1px solid var(--border-strong);
		border-bottom: 1px solid var(--border-strong);
		margin-top: -6px;
		flex-shrink: 0;
	}

	.binary {
		color: var(--text-primary);
		font-weight: 500;
		flex-shrink: 0;
	}

	.argv {
		color: var(--text-secondary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		min-width: 0;
	}

	.muted {
		color: var(--text-muted);
	}

	.inspector-footer {
		border-top: 1px solid var(--border-subtle);
		background: var(--bg-elevated);
		padding: 10px 20px;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}

	.inspector-row {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
		font-size: 11.5px;
	}

	.ins-label {
		color: var(--text-muted);
		text-transform: uppercase;
		letter-spacing: 0.04em;
		font-size: 10.5px;
		font-weight: 500;
	}

	.ins-val {
		color: var(--text-primary);
	}

	.ins-sep {
		color: var(--border-strong);
	}

	.inspector-argv {
		font-size: 12px;
		color: var(--text-secondary);
		background: var(--bg-terminal);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 6px 10px;
		word-break: break-all;
	}
</style>
