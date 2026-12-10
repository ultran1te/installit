<script lang="ts">
	import type { NetworkRequestEvent } from '$lib/types/telemetry';

	interface Props {
		requests: NetworkRequestEvent[];
	}

	let { requests }: Props = $props();

	let onlyFlagged = $state(false);
	let expandedKey = $state<string | null>(null);

	const filtered = $derived.by(() => {
		if (!onlyFlagged) return requests;
		return requests.filter(
			(r) => r.blocked || r.rate_limited || (r.canary_leaked && r.canary_leaked.length > 0)
		);
	});

	const totalEgressBytes = $derived(requests.reduce((acc, r) => acc + (r.req_bytes || 0), 0));
	const totalIngressBytes = $derived(requests.reduce((acc, r) => acc + (r.res_bytes || 0), 0));
	const leakCount = $derived(
		requests.reduce((acc, r) => acc + (r.canary_leaked ? r.canary_leaked.length : 0), 0)
	);

	function formatBytes(bytes: number): string {
		if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
		if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
		return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
	}

	function rowKey(req: NetworkRequestEvent): string {
		return `${req.seq}-${req.host}-${req.path}`;
	}

	function toggleExpand(key: string): void {
		expandedKey = expandedKey === key ? null : key;
	}
</script>

<div class="net-shell">
	<div class="net-toolbar">
		<div class="toolbar-left">
			<span class="kicker">Egress ledger</span>
			<span class="meta mono tabular">
				{requests.length} req · ↑ {formatBytes(totalEgressBytes)} · ↓ {formatBytes(totalIngressBytes)}
			</span>
			{#if leakCount > 0}
				<span class="tag tag-danger">{leakCount} canary leaked</span>
			{/if}
		</div>

		<label class="tool-check">
			<input type="checkbox" bind:checked={onlyFlagged} />
			<span>Flagged / blocked only</span>
		</label>
	</div>

	{#if filtered.length === 0}
		<div class="empty-state">
			{requests.length === 0
				? 'No outbound network traffic captured.'
				: 'No flagged requests match filter.'}
		</div>
	{:else}
		<div class="table-wrap">
			<table class="net-table">
				<thead>
					<tr>
						<th>Method</th>
						<th>Host / Path</th>
						<th>Status</th>
						<th>Req / Res</th>
						<th>Queue</th>
						<th>Flags</th>
					</tr>
				</thead>
				<tbody>
					{#each filtered as req (rowKey(req))}
						{@const key = rowKey(req)}
						{@const isExpanded = expandedKey === key}
						{@const hasLeak = req.canary_leaked && req.canary_leaked.length > 0}
						<tr
							class="net-row"
							class:expanded={isExpanded}
							class:row-danger={hasLeak || req.blocked}
							onclick={() => toggleExpand(key)}
						>
							<td class="mono method-cell">
								<span class="caret" class:open={isExpanded} aria-hidden="true">▸</span>
								<span class="method">{req.method}</span>
								<span class="proto">{req.proto}</span>
							</td>
							<td class="mono host-cell">
								<span class="host">{req.host}</span><span class="path">{req.path}</span>
							</td>
							<td class="mono tabular">
								<span
									class="status-code"
									class:code-clean={req.status >= 200 && req.status < 300 && !req.blocked}
									class:code-warn={req.status >= 300 && req.status < 400}
									class:code-danger={req.blocked || req.status >= 400}
								>
									{req.status}
								</span>
							</td>
							<td class="mono tabular muted">
								{formatBytes(req.req_bytes)} / {formatBytes(req.res_bytes)}
							</td>
							<td class="mono tabular muted">{req.queued_ms} ms</td>
							<td>
								<div class="flags">
									{#if hasLeak}
										{#each req.canary_leaked as cid (cid)}
											<span class="tag tag-danger">Exfil: {cid}</span>
										{/each}
									{/if}
									{#if req.blocked}
										<span class="tag tag-danger">Blocked</span>
									{/if}
									{#if req.rate_limited}
										<span class="tag tag-warn">Queued</span>
									{/if}
									{#if !hasLeak && !req.blocked && !req.rate_limited}
										<span class="muted">Clean</span>
									{/if}
								</div>
							</td>
						</tr>

						{#if isExpanded}
							<tr class="detail-row">
								<td colspan="6">
									<div class="detail-grid mono">
										<div class="detail-item">
											<span class="d-label">Endpoint</span>
											<span class="d-val">{req.proto}://{req.host}:{req.port}{req.path}</span>
										</div>
										<div class="detail-item">
											<span class="d-label">Resolved IP / PID</span>
											<span class="d-val tabular">{req.ip}:{req.port} · PID {req.pid}</span>
										</div>
										<div class="detail-item">
											<span class="d-label">Timestamp</span>
											<span class="d-val tabular">{req.ts}</span>
										</div>
										<div class="detail-item">
											<span class="d-label">Proxy Policy</span>
											<span class="d-val">
												{req.blocked
													? 'Blocked by SSRF / egress policy'
													: req.rate_limited
														? `Token-bucket queued (${req.queued_ms} ms delay)`
														: `Allowed (${req.queued_ms} ms)`}
											</span>
										</div>
										{#if hasLeak}
											<div class="detail-item detail-alert">
												<span class="d-label">Canary Tripwire Match</span>
												<span class="d-val danger">
													Observed canary token(s) in outbound payload: {req.canary_leaked.join(', ')}
												</span>
											</div>
										{/if}
									</div>
								</td>
							</tr>
						{/if}
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<style>
	.net-shell {
		display: flex;
		flex-direction: column;
		background: var(--bg-surface);
	}

	.net-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 8px 20px;
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}

	.toolbar-left {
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

	.net-table {
		width: 100%;
		border-collapse: collapse;
		font-size: 12px;
	}

	.net-table th {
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

	.net-table th:first-child,
	.net-table td:first-child {
		padding-left: 18px;
		border-left: 2px solid transparent;
	}

	.net-table th:last-child,
	.net-table td:last-child {
		padding-right: 20px;
	}

	.net-row {
		cursor: pointer;
		border-bottom: 1px solid var(--border-subtle);
	}

	.net-row:hover {
		background: var(--bg-elevated);
	}

	.net-row.expanded {
		background: var(--bg-active);
	}

	.net-row.row-danger td:first-child {
		border-left-color: var(--status-danger);
	}

	.net-table td {
		padding: 8px 12px;
		vertical-align: middle;
	}

	.method-cell {
		white-space: nowrap;
	}

	.caret {
		display: inline-block;
		width: 12px;
		color: var(--text-muted);
		transition: transform 0.1s ease;
	}

	.caret.open {
		transform: rotate(90deg);
		color: var(--text-primary);
	}

	.method {
		color: var(--text-primary);
		font-weight: 600;
		margin-right: 6px;
	}

	.proto {
		color: var(--text-muted);
		font-size: 11px;
		text-transform: uppercase;
	}

	.host-cell {
		max-width: 420px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.host {
		color: var(--text-primary);
	}

	.path {
		color: var(--text-secondary);
	}

	.status-code {
		font-weight: 600;
		color: var(--text-secondary);
	}

	.code-clean {
		color: var(--status-clean);
	}

	.code-warn {
		color: var(--status-warn);
	}

	.code-danger {
		color: var(--status-danger);
	}

	.flags {
		display: flex;
		align-items: center;
		gap: 5px;
		flex-wrap: wrap;
	}

	.muted {
		color: var(--text-muted);
	}

	.detail-row td {
		padding: 0 !important;
		background: var(--bg-terminal);
		border-bottom: 1px solid var(--border-subtle);
	}

	.detail-grid {
		padding: 12px 20px 12px 34px;
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
		gap: 10px 20px;
		font-size: 11.5px;
	}

	.detail-item {
		display: flex;
		flex-direction: column;
		gap: 2px;
	}

	.detail-alert {
		grid-column: 1 / -1;
		padding-top: 8px;
		border-top: 1px solid var(--border-subtle);
	}

	.d-label {
		font-family: var(--font-sans);
		font-size: 10.5px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
	}

	.d-val {
		color: var(--text-primary);
		word-break: break-all;
	}

	.d-val.danger {
		color: var(--status-danger);
	}
</style>
