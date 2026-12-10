<script lang="ts">
	import type { NetworkRequestEvent } from '$lib/types/telemetry';

	interface Props {
		requests: NetworkRequestEvent[];
		expanded?: boolean;
		onExpand?: () => void;
	}

	let { requests, expanded = false, onExpand }: Props = $props();

	let onlyFlagged = $state(false);
	let hostFilter = $state('');
	let expandedKey = $state<string | null>(null);

	const filtered = $derived.by(() => {
		const q = hostFilter.trim().toLowerCase();
		return requests.filter((r) => {
			if (
				onlyFlagged &&
				!r.blocked &&
				!r.rate_limited &&
				(!r.canary_leaked || r.canary_leaked.length === 0)
			) {
				return false;
			}
			if (
				q &&
				!r.host.toLowerCase().includes(q) &&
				!r.path.toLowerCase().includes(q) &&
				!r.ip.includes(q)
			) {
				return false;
			}
			return true;
		});
	});

	const totalEgressBytes = $derived(requests.reduce((acc, r) => acc + (r.req_bytes || 0), 0));
	const totalIngressBytes = $derived(requests.reduce((acc, r) => acc + (r.res_bytes || 0), 0));
	const leakCount = $derived(
		requests.reduce((acc, r) => acc + (r.canary_leaked ? r.canary_leaked.length : 0), 0)
	);
	const blockedCount = $derived(requests.filter((r) => r.blocked).length);

	const maxBytes = $derived.by(() => {
		let max = 1;
		for (const r of requests) {
			const total = (r.req_bytes || 0) + (r.res_bytes || 0);
			if (total > max) max = total;
		}
		return max;
	});

	function barPct(bytes: number): number {
		if (!Number.isFinite(bytes) || bytes <= 0) return 0;
		const pct = (Math.log10(bytes + 1) / Math.log10(maxBytes + 1)) * 100;
		return Math.max(6, Math.min(100, Math.round(pct)));
	}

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

<div class="net-card" class:is-expanded={expanded}>
	<div class="obs-card-head">
		<div class="obs-card-title-group">
			<span class="obs-card-icon" aria-hidden="true">
				<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
					<circle cx="7.5" cy="7.5" r="5.75" stroke="currentColor" stroke-width="1.25" />
					<ellipse cx="7.5" cy="7.5" rx="2.75" ry="5.75" stroke="currentColor" stroke-width="1.15" />
					<path d="M2 7.5H13" stroke="currentColor" stroke-width="1.15" />
				</svg>
			</span>
			<h3 class="obs-card-title">Network egress</h3>
			<span class="obs-card-count tabular">{requests.length}</span>
			{#if leakCount > 0}
				<span class="pill-badge pill-danger">{leakCount} leaked</span>
			{/if}
			{#if blockedCount > 0}
				<span class="pill-badge pill-warn">{blockedCount} blocked</span>
			{/if}
		</div>

		<div class="obs-card-actions">
			{#if expanded}
				<input
					type="search"
					class="search-input mono"
					placeholder="Filter host, path, or IP…"
					bind:value={hostFilter}
					aria-label="Filter network requests"
				/>
			{/if}
			<label class="tool-check">
				<input type="checkbox" bind:checked={onlyFlagged} />
				<span>Flagged</span>
			</label>
			{#if onExpand && !expanded}
				<button type="button" class="icon-pill-btn" onclick={onExpand}>
					<svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
						<path
							d="M7.5 1.75H10.25V4.5M4.5 10.25H1.75V7.5M10 2L6.75 5.25M2 10L5.25 6.75"
							stroke="currentColor"
							stroke-width="1.25"
							stroke-linecap="round"
							stroke-linejoin="round"
						/>
					</svg>
					Expand
				</button>
			{/if}
		</div>
	</div>

	{#if requests.length > 0}
		<div class="egress-summary-bar mono tabular">
			<span>↑ {formatBytes(totalEgressBytes)} sent</span>
			<span class="sep">·</span>
			<span>↓ {formatBytes(totalIngressBytes)} received</span>
		</div>
	{/if}

	{#if filtered.length === 0}
		<div class="empty-well">
			{requests.length === 0
				? 'No outbound network traffic captured.'
				: 'No network requests match the active filter.'}
		</div>
	{:else if expanded}
		<div class="table-scroll">
			<table class="net-table">
				<thead>
					<tr>
						<th>Protocol</th>
						<th>Host &amp; path</th>
						<th>Status</th>
						<th>Transfer</th>
						<th>Queue</th>
						<th>Flags</th>
					</tr>
				</thead>
				<tbody>
					{#each filtered as req (rowKey(req))}
						{@const key = rowKey(req)}
						{@const isOpen = expandedKey === key}
						{@const hasLeak = req.canary_leaked && req.canary_leaked.length > 0}
						<tr
							class="net-tr"
							class:open={isOpen}
							class:row-danger={hasLeak}
							class:row-warn={!hasLeak && req.blocked}
							onclick={() => toggleExpand(key)}
						>
							<td class="mono method-td">
								<span class="caret" class:open={isOpen}>▸</span>
								<span class="proto-pill">{req.proto.toUpperCase()} {req.method}</span>
							</td>
							<td class="mono host-td">
								<div class="host-line">
									<span class="host-ink">{req.host}</span><span class="path-ink">{req.path}</span>
								</div>
								<div class="ip-line tabular">{req.ip}:{req.port} · PID {req.pid}</div>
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
							<td class="mono tabular transfer-td">
								<div class="bytes-nums">
									↑ {formatBytes(req.req_bytes)} / ↓ {formatBytes(req.res_bytes)}
								</div>
								<div class="micro-bars" aria-hidden="true">
									<span class="mbar mbar-up" style={`width: ${barPct(req.req_bytes)}%`}></span>
									<span class="mbar mbar-dn" style={`width: ${barPct(req.res_bytes)}%`}></span>
								</div>
							</td>
							<td class="mono tabular muted">{req.queued_ms} ms</td>
							<td>
								<div class="flag-group">
									{#if hasLeak}
										{#each req.canary_leaked as cid (cid)}
											<span class="pill-badge pill-danger">Canary leaked: {cid}</span>
										{/each}
									{/if}
									{#if req.blocked}
										<span class="pill-badge pill-warn">Blocked SSRF</span>
									{/if}
									{#if req.rate_limited}
										<span class="pill-badge pill-info">Queued</span>
									{/if}
									{#if !hasLeak && !req.blocked && !req.rate_limited}
										<span class="muted">Clean</span>
									{/if}
								</div>
							</td>
						</tr>

						{#if isOpen}
							<tr class="detail-tr">
								<td colspan="6">
									<div class="detail-grid mono">
										<div class="d-item">
											<span class="d-k">Endpoint</span>
											<span class="d-v">{req.proto}://{req.host}:{req.port}{req.path}</span>
										</div>
										<div class="d-item">
											<span class="d-k">Resolved IP &amp; PID</span>
											<span class="d-v tabular">{req.ip}:{req.port} · PID {req.pid}</span>
										</div>
										<div class="d-item">
											<span class="d-k">Timestamp</span>
											<span class="d-v tabular">{req.ts}</span>
										</div>
										<div class="d-item">
											<span class="d-k">Proxy policy</span>
											<span class="d-v">
												{req.blocked
													? 'Blocked by SSRF / egress policy'
													: req.rate_limited
														? `Token-bucket queued (${req.queued_ms} ms)`
														: `Allowed (${req.queued_ms} ms)`}
											</span>
										</div>
									</div>
								</td>
							</tr>
						{/if}
					{/each}
				</tbody>
			</table>
		</div>
	{:else}
		<div class="feed-scroll">
			{#each filtered as req (rowKey(req))}
				{@const key = rowKey(req)}
				{@const isOpen = expandedKey === key}
				{@const hasLeak = req.canary_leaked && req.canary_leaked.length > 0}
				<div
					class="feed-item"
					class:risk-danger={hasLeak}
					class:risk-warn={!hasLeak && req.blocked}
				>
					<button type="button" class="feed-btn" onclick={() => toggleExpand(key)}>
						<div class="feed-row-1">
							<span class="proto-pill mono">{req.proto.toUpperCase()} {req.method}</span>
							<span class="feed-host mono" title={`${req.host}${req.path}`}>
								<span class="host-ink">{req.host}</span><span class="path-ink">{req.path}</span>
							</span>
							<span
								class="status-code mono tabular"
								class:code-clean={req.status >= 200 && req.status < 300 && !req.blocked}
								class:code-warn={req.status >= 300 && req.status < 400}
								class:code-danger={req.blocked || req.status >= 400}
							>
								{req.status}
							</span>
						</div>

						<div class="feed-row-2">
							<span class="ip-meta mono tabular">{req.ip}:{req.port}</span>
							<div class="flag-group">
								{#if hasLeak}
									<span class="pill-badge pill-danger">Canary leaked</span>
								{/if}
								{#if req.blocked}
									<span class="pill-badge pill-warn">Blocked SSRF</span>
								{/if}
								{#if req.rate_limited && !hasLeak}
									<span class="pill-badge pill-info">Queued</span>
								{/if}
							</div>
						</div>

						<div class="feed-row-3">
							<div class="micro-bars" aria-hidden="true">
								<span class="mbar mbar-up" style={`width: ${barPct(req.req_bytes)}%`}></span>
								<span class="mbar mbar-dn" style={`width: ${barPct(req.res_bytes)}%`}></span>
							</div>
							<span class="bytes-mini mono tabular">
								↑{formatBytes(req.req_bytes)} · ↓{formatBytes(req.res_bytes)}
							</span>
						</div>
					</button>

					{#if isOpen}
						<div class="feed-detail mono">
							<div><span class="d-k">Endpoint</span> {req.proto}://{req.host}:{req.port}{req.path}</div>
							<div>
								<span class="d-k">PID</span> {req.pid} · <span class="d-k">Queue</span> {req.queued_ms}ms
							</div>
							{#if hasLeak}
								<div class="danger-line">Canary leaked: {req.canary_leaked.join(', ')}</div>
							{/if}
						</div>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</div>

<style>
	.net-card {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}

	.search-input {
		width: 210px;
		height: 28px;
		padding: 0 10px;
		background: var(--bg-well);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: 12px;
		color: var(--text-primary);
	}

	.search-input::placeholder {
		color: var(--text-muted);
	}

	.tool-check {
		display: inline-flex;
		align-items: center;
		gap: 5px;
		font-size: 12px;
		color: var(--text-secondary);
		cursor: pointer;
	}

	.tool-check input {
		accent-color: var(--viz-blue);
	}

	.egress-summary-bar {
		padding: 8px 18px;
		background: var(--bg-track);
		border-bottom: 1px solid var(--border-hairline);
		font-size: 11.5px;
		color: var(--text-muted);
		display: flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}

	.sep {
		opacity: 0.5;
	}

	.empty-well {
		padding: 36px 20px;
		color: var(--text-muted);
		font-size: 13px;
	}

	.feed-scroll {
		flex: 1;
		overflow-y: auto;
		max-height: 390px;
		display: flex;
		flex-direction: column;
	}

	.feed-item {
		border-bottom: 1px solid var(--border-hairline);
		border-left: 2px solid transparent;
	}

	.feed-item:last-child {
		border-bottom: none;
	}

	.feed-item.risk-danger {
		border-left-color: var(--viz-rose);
		background: rgba(244, 63, 94, 0.04);
	}

	.feed-item.risk-warn {
		border-left-color: var(--viz-amber);
		background: rgba(245, 158, 11, 0.04);
	}

	.feed-btn {
		width: 100%;
		background: transparent;
		border: none;
		padding: 12px 16px;
		text-align: left;
		display: flex;
		flex-direction: column;
		gap: 6px;
		transition: background-color 0.1s ease;
	}

	.feed-btn:hover {
		background: var(--bg-elevated);
	}

	.feed-row-1 {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
	}

	.proto-pill {
		font-size: 10.5px;
		font-weight: 500;
		padding: 1px 7px;
		border-radius: 5px;
		background: var(--bg-track);
		border: 1px solid var(--border-subtle);
		color: var(--text-secondary);
		flex-shrink: 0;
	}

	.feed-host {
		flex: 1;
		min-width: 0;
		font-size: 12px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.host-ink {
		color: var(--text-primary);
		font-weight: 500;
	}

	.path-ink {
		color: var(--text-muted);
	}

	.status-code {
		font-size: 11.5px;
		font-weight: 600;
		color: var(--text-secondary);
		flex-shrink: 0;
	}

	.code-clean {
		color: var(--viz-emerald);
	}

	.code-warn {
		color: var(--viz-amber);
	}

	.code-danger {
		color: var(--viz-rose);
	}

	.feed-row-2 {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		flex-wrap: wrap;
	}

	.ip-meta {
		font-size: 11px;
		color: var(--text-muted);
	}

	.flag-group {
		display: flex;
		align-items: center;
		gap: 5px;
		flex-wrap: wrap;
	}

	.feed-row-3 {
		display: flex;
		align-items: center;
		gap: 10px;
	}

	.micro-bars {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 3px;
		max-width: 140px;
	}

	.mbar {
		display: block;
		height: 3px;
		border-radius: 99px;
	}

	.mbar-up {
		background: var(--viz-amber);
		opacity: 0.85;
	}

	.mbar-dn {
		background: var(--viz-blue);
		opacity: 0.78;
	}

	.bytes-mini {
		font-size: 11px;
		color: var(--text-muted);
		margin-left: auto;
	}

	.feed-detail {
		margin: 0 14px 12px;
		padding: 10px 12px;
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 8px;
		font-size: 11.5px;
		color: var(--text-secondary);
		display: flex;
		flex-direction: column;
		gap: 4px;
		word-break: break-all;
	}

	.d-k {
		color: var(--text-muted);
		margin-right: 4px;
	}

	.danger-line {
		color: var(--viz-rose);
		font-weight: 500;
	}

	/* Expanded Table View */
	.table-scroll {
		flex: 1;
		overflow: auto;
		min-height: 0;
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
		padding: 10px 14px;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--text-muted);
		background: var(--bg-track);
		border-bottom: 1px solid var(--border-hairline);
		white-space: nowrap;
	}

	.net-table td {
		padding: 11px 14px;
		border-bottom: 1px solid var(--border-hairline);
		vertical-align: middle;
	}

	.net-tr {
		cursor: pointer;
	}

	.net-tr:hover td {
		background: var(--bg-elevated);
	}

	.net-tr.open td {
		background: var(--bg-active);
	}

	.net-tr td:first-child {
		border-left: 2px solid transparent;
	}

	.net-tr.row-danger td:first-child {
		border-left-color: var(--viz-rose);
	}

	.net-tr.row-warn td:first-child {
		border-left-color: var(--viz-amber);
	}

	.method-td {
		white-space: nowrap;
	}

	.caret {
		display: inline-block;
		width: 14px;
		color: var(--text-muted);
		transition: transform 0.1s ease;
	}

	.caret.open {
		transform: rotate(90deg);
		color: var(--text-primary);
	}

	.host-td {
		max-width: 380px;
	}

	.host-line {
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.ip-line {
		font-size: 11px;
		color: var(--text-muted);
		margin-top: 2px;
	}

	.transfer-td {
		min-width: 150px;
	}

	.bytes-nums {
		font-size: 11px;
		color: var(--text-secondary);
		margin-bottom: 4px;
	}

	.muted {
		color: var(--text-muted);
	}

	.detail-tr td {
		padding: 0 !important;
		background: var(--bg-well);
	}

	.detail-grid {
		padding: 14px 20px;
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
		gap: 12px 20px;
		font-size: 11.5px;
	}

	.d-item {
		display: flex;
		flex-direction: column;
		gap: 3px;
	}

	.d-v {
		color: var(--text-primary);
		word-break: break-all;
	}
</style>
