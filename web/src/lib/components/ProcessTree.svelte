<script lang="ts">
	import type { LingeringProcess, ProcessExecEvent } from '$lib/types/telemetry';

	interface Props {
		processes: ProcessExecEvent[];
		lingeringProcesses?: LingeringProcess[];
		expanded?: boolean;
		onExpand?: () => void;
	}

	type ProcRisk = 'critical' | 'high' | 'warn' | 'normal';

	interface TreeNode {
		key: string;
		proc: ProcessExecEvent;
		depth: number;
		ancestorLines: boolean[];
		isLast: boolean;
		risk: ProcRisk;
		riskLabel: string | null;
		isLingering: boolean;
	}

	let { processes, lingeringProcesses = [], expanded = false, onExpand }: Props = $props();

	let selectedKey = $state<string | null>(null);
	let searchQuery = $state('');
	let copiedCmd = $state(false);

	const lingeringPidSet = $derived(new Set(lingeringProcesses.map((p) => p.pid)));

	function classifyProc(
		proc: ProcessExecEvent,
		isLingering: boolean
	): { risk: ProcRisk; label: string | null } {
		const cmd = proc.argv.join(' ').toLowerCase();
		if (proc.binary.includes('installit-shims/sudo') || cmd.includes('sudo ')) {
			return { risk: 'critical', label: 'Sudo blocked' };
		}
		if (proc.binary.includes('installit-shims/systemctl') || cmd.includes('systemctl')) {
			return { risk: 'critical', label: 'Persistence' };
		}
		if (proc.binary.includes('installit-shims')) {
			return { risk: 'high', label: 'Shim intercept' };
		}
		if (isLingering) {
			return { risk: 'high', label: 'Lingering daemon' };
		}
		if (cmd.includes('base64') || cmd.includes('eval ') || cmd.includes('exec(')) {
			return { risk: 'high', label: 'Obfuscated' };
		}
		if (cmd.includes('--daemon') || cmd.includes('nohup')) {
			return { risk: 'warn', label: 'Background' };
		}
		return { risk: 'normal', label: null };
	}

	function basename(binPath: string): string {
		const idx = binPath.lastIndexOf('/');
		return idx >= 0 ? binPath.slice(idx + 1) : binPath;
	}

	const treeNodes = $derived.by<TreeNode[]>(() => {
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

		const rows: TreeNode[] = [];
		const visited = new Set<string>();

		function walk(
			proc: ProcessExecEvent,
			depth: number,
			ancestorLines: boolean[],
			isLast: boolean
		): void {
			const key = `${proc.pid}-${proc.seq}`;
			if (visited.has(key)) return;
			visited.add(key);

			const isLingering = lingeringPidSet.has(proc.pid);
			const { risk, label } = classifyProc(proc, isLingering);

			rows.push({
				key,
				proc,
				depth,
				ancestorLines,
				isLast,
				risk,
				riskLabel: label,
				isLingering
			});

			const kids = childrenMap.get(proc.pid) ?? [];
			const nextAncestors = depth === 0 ? [] : [...ancestorLines, !isLast];
			kids.forEach((kid, idx) => {
				walk(kid, Math.min(depth + 1, 7), nextAncestors, idx === kids.length - 1);
			});
		}

		roots.forEach((root, idx) => {
			walk(root, 0, [], idx === roots.length - 1);
		});

		return rows;
	});

	const visibleNodes = $derived.by<TreeNode[]>(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return treeNodes;
		return treeNodes.filter(
			(n) =>
				n.proc.binary.toLowerCase().includes(q) ||
				n.proc.argv.join(' ').toLowerCase().includes(q) ||
				String(n.proc.pid).includes(q)
		);
	});

	const flaggedCount = $derived(treeNodes.filter((n) => n.risk !== 'normal').length);

	const selectedNode = $derived.by<TreeNode | null>(() => {
		if (visibleNodes.length === 0) return null;
		if (selectedKey) {
			const found = visibleNodes.find((n) => n.key === selectedKey);
			if (found) return found;
		}
		const firstFlagged = visibleNodes.find((n) => n.risk !== 'normal');
		return firstFlagged ?? visibleNodes[0];
	});

	async function copyCommand(text: string): Promise<void> {
		try {
			await navigator.clipboard.writeText(text);
			copiedCmd = true;
			setTimeout(() => {
				copiedCmd = false;
			}, 1300);
		} catch {
			// Clipboard unavailable
		}
	}
</script>

<div class="proc-card" class:is-expanded={expanded}>
	<div class="obs-card-head">
		<div class="obs-card-title-group">
			<span class="obs-card-icon" aria-hidden="true">
				<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
					<rect x="1.5" y="1.75" width="4" height="3.25" rx="1" stroke="currentColor" stroke-width="1.25" />
					<rect x="9.5" y="1.75" width="4" height="3.25" rx="1" stroke="currentColor" stroke-width="1.25" />
					<rect x="9.5" y="9.75" width="4" height="3.25" rx="1" stroke="currentColor" stroke-width="1.25" />
					<path
						d="M5.5 3.4H9.5M3.5 5V11.4H9.5"
						stroke="currentColor"
						stroke-width="1.2"
						stroke-linecap="round"
						stroke-linejoin="round"
					/>
				</svg>
			</span>
			<h3 class="obs-card-title">Process tree</h3>
			<span class="obs-card-count tabular">{processes.length}</span>
			{#if flaggedCount > 0}
				<span class="pill-badge pill-warn">{flaggedCount} flagged</span>
			{/if}
			{#if lingeringProcesses.length > 0}
				<span class="pill-badge pill-danger">{lingeringProcesses.length} lingering</span>
			{/if}
		</div>

		<div class="obs-card-actions">
			{#if expanded}
				<input
					type="search"
					class="search-input mono"
					placeholder="Filter binary, args, or PID…"
					bind:value={searchQuery}
					aria-label="Filter processes"
				/>
			{/if}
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

	{#if visibleNodes.length === 0}
		<div class="empty-well">
			{processes.length === 0
				? 'Awaiting process execution telemetry…'
				: 'No processes match the current filter.'}
		</div>
	{:else}
		<div class="proc-body" class:split-body={expanded}>
			<div class="tree-scroll" role="listbox" aria-label="Process execution hierarchy">
				{#each visibleNodes as node (node.key)}
					{@const isSelected = selectedNode?.key === node.key}
					<button
						type="button"
						role="option"
						aria-selected={isSelected}
						class={`tree-row risk-${node.risk}`}
						class:selected={isSelected}
						onclick={() => (selectedKey = node.key)}
					>
						{#if node.depth > 0}
							<span class="rails" aria-hidden="true">
								{#each node.ancestorLines as hasLine, idx (idx)}
									<span class="rail-slot" class:has-vline={hasLine}></span>
								{/each}
								<span class="rail-branch" class:is-last={node.isLast}></span>
							</span>
						{/if}

						<span class="node-pill">
							<span class="node-main">
								<span class="pid-tag mono tabular">{node.proc.pid}</span>
								<span class="bin-name mono">{basename(node.proc.binary)}</span>
								<span class="argv-preview mono">{node.proc.argv.join(' ')}</span>
							</span>
							{#if node.riskLabel}
								<span
									class={`pill-badge ${node.risk === 'critical' ? 'pill-danger' : 'pill-warn'}`}
								>
									{node.riskLabel}
								</span>
							{/if}
						</span>
					</button>
				{/each}
			</div>

			{#if selectedNode}
				<div class="inspector-well">
					<div class="inspector-head">
						<div class="inspector-meta mono tabular">
							<span><span class="meta-k">PID</span> {selectedNode.proc.pid}</span>
							<span><span class="meta-k">PPID</span> {selectedNode.proc.ppid}</span>
							<span><span class="meta-k">UID</span> {selectedNode.proc.uid}</span>
							<span><span class="meta-k">CWD</span> {selectedNode.proc.cwd || '—'}</span>
						</div>
						<button
							type="button"
							class="copy-btn"
							onclick={() => copyCommand(selectedNode.proc.argv.join(' '))}
						>
							{copiedCmd ? 'Copied' : 'Copy'}
						</button>
					</div>

					<div class="inspector-bin mono">
						<span class="meta-k">Binary</span>
						<span>{selectedNode.proc.binary}</span>
					</div>

					<pre class="inspector-argv mono">{selectedNode.proc.argv.join(' ')}</pre>
				</div>
			{/if}
		</div>
	{/if}
</div>

<style>
	.proc-card {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}

	.search-input {
		width: 220px;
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

	.empty-well {
		padding: 36px 20px;
		color: var(--text-muted);
		font-size: 13px;
	}

	.proc-body {
		display: flex;
		flex-direction: column;
		flex: 1;
		min-height: 0;
	}

	.proc-body.split-body {
		display: grid;
		grid-template-columns: minmax(0, 1.35fr) minmax(320px, 0.85fr);
		overflow: hidden;
	}

	.tree-scroll {
		flex: 1;
		overflow-y: auto;
		overflow-x: auto;
		min-height: 0;
		max-height: 290px;
		padding: 12px 14px;
		display: flex;
		flex-direction: column;
		gap: 5px;
	}

	.is-expanded .tree-scroll {
		max-height: none;
		border-right: 1px solid var(--border-hairline);
	}

	.tree-row {
		width: 100%;
		background: transparent;
		border: none;
		padding: 0;
		display: flex;
		align-items: stretch;
		text-align: left;
		min-height: 34px;
	}

	.rails {
		display: inline-flex;
		align-items: stretch;
		flex-shrink: 0;
	}

	.rail-slot {
		width: 18px;
		position: relative;
		flex-shrink: 0;
	}

	.rail-slot.has-vline::before {
		content: '';
		position: absolute;
		left: 8px;
		top: -5px;
		bottom: -5px;
		width: 1px;
		background: rgba(255, 255, 255, 0.14);
	}

	.rail-branch {
		width: 20px;
		position: relative;
		flex-shrink: 0;
	}

	.rail-branch::before {
		content: '';
		position: absolute;
		left: 8px;
		top: -5px;
		bottom: -5px;
		width: 1px;
		background: rgba(255, 255, 255, 0.14);
	}

	.rail-branch.is-last::before {
		bottom: 50%;
	}

	.rail-branch::after {
		content: '';
		position: absolute;
		left: 8px;
		top: 50%;
		width: 12px;
		height: 1px;
		background: rgba(255, 255, 255, 0.14);
	}

	.node-pill {
		flex: 1;
		min-width: 0;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 10px;
		padding: 6px 11px;
		background: var(--bg-track);
		border: 1px solid var(--border-hairline);
		border-radius: var(--radius-md);
		transition:
			background-color 0.12s ease,
			border-color 0.12s ease;
	}

	.tree-row:hover .node-pill {
		background: var(--bg-elevated);
		border-color: var(--border-subtle);
	}

	.tree-row.selected .node-pill {
		background: var(--bg-active);
		border-color: var(--viz-blue-border);
	}

	.tree-row.risk-critical .node-pill {
		border-left: 2px solid var(--viz-rose);
	}

	.tree-row.risk-high .node-pill,
	.tree-row.risk-warn .node-pill {
		border-left: 2px solid var(--viz-amber);
	}

	.node-main {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
		flex: 1;
	}

	.pid-tag {
		font-size: 11px;
		font-weight: 500;
		padding: 1px 6px;
		border-radius: 5px;
		background: var(--viz-blue-bg);
		color: var(--viz-blue);
		flex-shrink: 0;
	}

	.bin-name {
		font-size: 12px;
		font-weight: 500;
		color: var(--text-primary);
		flex-shrink: 0;
	}

	.argv-preview {
		font-size: 11.5px;
		color: var(--text-muted);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		min-width: 0;
	}

	.inspector-well {
		margin: 0 14px 14px;
		padding: 12px 14px;
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 10px;
		display: flex;
		flex-direction: column;
		gap: 8px;
		flex-shrink: 0;
	}

	.is-expanded .inspector-well {
		margin: 16px;
		overflow-y: auto;
	}

	.inspector-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 10px;
		flex-wrap: wrap;
	}

	.inspector-meta {
		display: flex;
		align-items: center;
		gap: 14px;
		flex-wrap: wrap;
		font-size: 11.5px;
		color: var(--text-primary);
	}

	.meta-k {
		color: var(--text-muted);
		margin-right: 4px;
	}

	.copy-btn {
		background: var(--bg-elevated);
		border: 1px solid var(--border-subtle);
		border-radius: 6px;
		padding: 2px 9px;
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.copy-btn:hover {
		color: var(--text-primary);
		border-color: var(--border-strong);
	}

	.inspector-bin {
		font-size: 11.5px;
		color: var(--text-secondary);
		word-break: break-all;
	}

	.inspector-argv {
		margin: 0;
		padding: 9px 11px;
		background: var(--bg-surface);
		border: 1px solid var(--border-hairline);
		border-radius: 7px;
		font-size: 11.5px;
		line-height: 1.55;
		color: var(--text-primary);
		white-space: pre-wrap;
		word-break: break-all;
		max-height: 84px;
		overflow-y: auto;
	}

	.is-expanded .inspector-argv {
		max-height: 240px;
	}

	@media (max-width: 900px) {
		.proc-body.split-body {
			grid-template-columns: 1fr;
		}

		.is-expanded .tree-scroll {
			border-right: none;
			border-bottom: 1px solid var(--border-hairline);
		}
	}
</style>
