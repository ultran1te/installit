<script lang="ts">
	import type { FsDiffEvent } from '$lib/types/telemetry';

	interface Props {
		diff: FsDiffEvent | null;
		expanded?: boolean;
		onExpand?: () => void;
	}

	type ChangeKind = 'A' | 'M' | 'D' | 'E';

	interface UnifiedFsItem {
		key: string;
		kind: ChangeKind;
		path: string;
		size?: number;
		sizeBefore?: number;
		sizeAfter?: number;
		mode?: string;
		executable?: boolean;
		inPath?: boolean;
		sha256?: string;
		diffText?: string;
		ops?: string[];
		detail?: string;
	}

	let { diff, expanded = false, onExpand }: Props = $props();

	let filterKind = $state<'ALL' | ChangeKind>('ALL');
	let selectedKey = $state<string | null>(null);
	let copiedHash = $state(false);

	$effect(() => {
		const _diffRef = diff;
		filterKind = 'ALL';
		selectedKey = null;
	});

	function formatDiffMode(mode: string): string {
		switch (mode) {
			case 'root_overlayfs':
				return 'Root OverlayFS';
			case 'ebpf_hybrid':
				return 'eBPF hybrid';
			case 'overlayfs':
				return 'OverlayFS';
			case 'snapshot':
				return 'Snapshot';
			default:
				return mode;
		}
	}

	function symbolFor(kind: ChangeKind): string {
		switch (kind) {
			case 'A':
				return '+';
			case 'M':
				return '~';
			case 'D':
				return '-';
			case 'E':
				return '!';
		}
	}

	const ephemeralItems = $derived.by<UnifiedFsItem[]>(() => {
		if (!diff?.ephemeral) return [];
		return diff.ephemeral.map((entry) => {
			if (typeof entry === 'string') {
				return {
					key: `E:${entry}`,
					kind: 'E' as const,
					path: entry
				};
			}
			return {
				key: `E:${entry.path}`,
				kind: 'E' as const,
				path: entry.path,
				size: entry.size,
				executable: entry.executable,
				ops: entry.ops,
				detail: entry.detail
			};
		});
	});

	const allItems = $derived.by<UnifiedFsItem[]>(() => {
		if (!diff) return [];
		const list: UnifiedFsItem[] = [];
		for (const f of diff.modified) {
			list.push({
				key: `M:${f.path}`,
				kind: 'M',
				path: f.path,
				sizeBefore: f.size_before,
				sizeAfter: f.size_after,
				diffText: f.diff
			});
		}
		for (const e of ephemeralItems) {
			list.push(e);
		}
		const createdSorted = [...diff.created].sort((a, b) => {
			const aScore = (a.in_path ? 2 : 0) + (a.executable ? 1 : 0);
			const bScore = (b.in_path ? 2 : 0) + (b.executable ? 1 : 0);
			return bScore - aScore;
		});
		for (const f of createdSorted) {
			list.push({
				key: `A:${f.path}`,
				kind: 'A',
				path: f.path,
				size: f.size,
				mode: f.mode,
				executable: f.executable,
				inPath: f.in_path,
				sha256: f.sha256
			});
		}
		for (const d of diff.deleted) {
			const p = typeof d === 'string' ? d : d.path;
			list.push({
				key: `D:${p}`,
				kind: 'D',
				path: p,
				sizeBefore: typeof d === 'string' ? undefined : d.size_before
			});
		}
		return list;
	});

	const effectiveFilterKind = $derived<'ALL' | ChangeKind>(
		filterKind === 'E' && ephemeralItems.length === 0 ? 'ALL' : filterKind
	);

	const filteredItems = $derived.by(() => {
		if (effectiveFilterKind === 'ALL') return allItems;
		return allItems.filter((item) => item.kind === effectiveFilterKind);
	});

	const selectedItem = $derived.by<UnifiedFsItem | null>(() => {
		if (filteredItems.length === 0) return null;
		if (selectedKey) {
			const found = filteredItems.find((i) => i.key === selectedKey);
			if (found) return found;
		}
		const withDiff = filteredItems.find((i) => i.kind === 'M' && Boolean(i.diffText));
		if (withDiff) return withDiff;
		const eph = filteredItems.find((i) => i.kind === 'E');
		if (eph) return eph;
		const inPathBin = filteredItems.find((i) => i.inPath && i.executable);
		if (inPathBin) return inPathBin;
		return filteredItems[0];
	});

	function formatSize(bytes: number | undefined): string {
		if (bytes === undefined || !Number.isFinite(bytes)) return '—';
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
		return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
	}

	function diffLineKind(line: string): 'add' | 'del' | 'hunk' | 'ctx' {
		if (line.startsWith('+') && !line.startsWith('+++')) return 'add';
		if (line.startsWith('-') && !line.startsWith('---')) return 'del';
		if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) return 'hunk';
		return 'ctx';
	}

	async function copySha(hash: string): Promise<void> {
		try {
			await navigator.clipboard.writeText(hash);
			copiedHash = true;
			setTimeout(() => {
				copiedHash = false;
			}, 1400);
		} catch {
			// Clipboard unavailable
		}
	}
</script>

<div class="fs-card" class:is-expanded={expanded}>
	<div class="obs-card-head">
		<div class="obs-card-title-group">
			<span class="obs-card-icon" aria-hidden="true">
				<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
					<path
						d="M2 3.25C2 2.7 2.45 2.25 3 2.25H6.1L7.4 3.75H12C12.55 3.75 13 4.2 13 4.75V11.75C13 12.3 12.55 12.75 12 12.75H3C2.45 12.75 2 12.3 2 11.75V3.25Z"
						stroke="currentColor"
						stroke-width="1.25"
						stroke-linejoin="round"
					/>
				</svg>
			</span>
			<h3 class="obs-card-title">Filesystem explorer</h3>
			<span class="obs-card-count tabular">{allItems.length}</span>
			{#if diff}
				<span class="pill-badge">{formatDiffMode(diff.mode)}</span>
			{/if}
		</div>

		<div class="obs-card-actions">
			<div class="seg-track">
				<button
					type="button"
					class="f-btn"
					class:active={effectiveFilterKind === 'ALL'}
					onclick={() => (filterKind = 'ALL')}
				>
					All
				</button>
				<button
					type="button"
					class="f-btn mono f-add"
					class:active={effectiveFilterKind === 'A'}
					onclick={() => (filterKind = 'A')}
					title="Created files"
				>
					+{diff?.created.length ?? 0}
				</button>
				<button
					type="button"
					class="f-btn mono f-mod"
					class:active={effectiveFilterKind === 'M'}
					onclick={() => (filterKind = 'M')}
					title="Modified files"
				>
					~{diff?.modified.length ?? 0}
				</button>
				<button
					type="button"
					class="f-btn mono f-del"
					class:active={effectiveFilterKind === 'D'}
					onclick={() => (filterKind = 'D')}
					title="Deleted files"
				>
					-{diff?.deleted.length ?? 0}
				</button>
				{#if ephemeralItems.length > 0}
					<button
						type="button"
						class="f-btn mono f-eph"
						class:active={effectiveFilterKind === 'E'}
						onclick={() => (filterKind = 'E')}
						title="Ephemeral files"
					>
						!{ephemeralItems.length}
					</button>
				{/if}
			</div>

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

	{#if !diff}
		<div class="empty-well">Filesystem diff will appear once execution finishes.</div>
	{:else if allItems.length === 0}
		<div class="empty-well">No filesystem mutations detected across the environment.</div>
	{:else}
		<div class="fs-split">
			<div class="file-list" role="listbox" aria-label="Mutated files">
				{#each filteredItems as item (item.key)}
					<button
						type="button"
						role="option"
						aria-selected={selectedItem?.key === item.key}
						class="file-row"
						class:selected={selectedItem?.key === item.key}
						onclick={() => (selectedKey = item.key)}
					>
						<span
							class="status-mark mono"
							class:mark-a={item.kind === 'A'}
							class:mark-m={item.kind === 'M'}
							class:mark-d={item.kind === 'D'}
							class:mark-e={item.kind === 'E'}
						>
							{symbolFor(item.kind)}
						</span>
						<span class="file-path mono" title={item.path}>{item.path}</span>
						{#if item.inPath && item.executable}
							<span class="mini-badge badge-path mono">$PATH</span>
						{:else if item.kind === 'E'}
							<span class="mini-badge badge-eph">Temp</span>
						{/if}
					</button>
				{/each}
			</div>

			<div class="detail-pane">
				{#if selectedItem}
					<div class="detail-header">
						<div class="detail-title-row">
							<span
								class="status-mark mono"
								class:mark-a={selectedItem.kind === 'A'}
								class:mark-m={selectedItem.kind === 'M'}
								class:mark-d={selectedItem.kind === 'D'}
								class:mark-e={selectedItem.kind === 'E'}
							>
								{symbolFor(selectedItem.kind)}
							</span>
							<code class="detail-path mono">{selectedItem.path}</code>
							{#if selectedItem.inPath && selectedItem.executable}
								<span class="pill-badge pill-info">$PATH executable</span>
							{:else if selectedItem.executable}
								<span class="pill-badge">Executable</span>
							{/if}
							{#if selectedItem.kind === 'E'}
								<span class="pill-badge pill-warn">Ephemeral</span>
							{/if}
						</div>

						<div class="meta-grid mono tabular">
							{#if selectedItem.kind === 'A'}
								<span>Mode {selectedItem.mode ?? '—'}</span>
								<span>{formatSize(selectedItem.size)}</span>
								{#if selectedItem.sha256}
									<span class="sha-wrap">
										SHA-256 {selectedItem.sha256.slice(0, 16)}…
										<button
											type="button"
											class="copy-sha"
											onclick={() => copySha(selectedItem.sha256 ?? '')}
										>
											{copiedHash ? 'Copied' : 'Copy'}
										</button>
									</span>
								{/if}
							{:else if selectedItem.kind === 'M'}
								<span>
									{formatSize(selectedItem.sizeBefore)} → {formatSize(selectedItem.sizeAfter)}
								</span>
							{:else if selectedItem.kind === 'E'}
								<span>Created and deleted before exit</span>
								{#if selectedItem.ops && selectedItem.ops.length > 0}
									<span>Ops: {selectedItem.ops.join(', ')}</span>
								{/if}
							{:else}
								<span>Deleted during execution</span>
							{/if}
						</div>
					</div>

					{#if selectedItem.diffText}
						<div class="diff-well">
							<div class="diff-viewport mono">
								{#each selectedItem.diffText.split('\n') as line, idx (idx)}
									{@const kind = diffLineKind(line)}
									<div class={`diff-row diff-${kind}`}>
										<span class="diff-ln tabular">{idx + 1}</span>
										<span class="diff-code">{line}</span>
									</div>
								{/each}
							</div>
						</div>
					{:else if selectedItem.kind === 'A'}
						<div class="detail-note">
							New {selectedItem.executable ? 'executable binary' : 'file'} created during execution.
							{#if selectedItem.sha256}
								<div class="full-sha mono">sha256: {selectedItem.sha256}</div>
							{/if}
						</div>
					{:else if selectedItem.kind === 'E'}
						<div class="detail-note">
							{selectedItem.detail ??
								'Created or modified during execution and removed before command exit — typical of temporary staging scripts or self-deleting droppers.'}
						</div>
					{:else}
						<div class="detail-note">No unified diff available for this entry.</div>
					{/if}
				{/if}
			</div>
		</div>
	{/if}
</div>

<style>
	.fs-card {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}

	.f-btn {
		background: transparent;
		border: none;
		border-radius: 5px;
		padding: 3px 8px;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--text-muted);
	}

	.f-btn:hover {
		color: var(--text-primary);
	}

	.f-btn.active {
		background: var(--bg-active);
		color: var(--text-primary);
	}

	.f-btn.f-add.active {
		color: var(--viz-emerald);
	}

	.f-btn.f-mod.active,
	.f-btn.f-eph.active {
		color: var(--viz-amber);
	}

	.f-btn.f-del.active {
		color: var(--viz-rose);
	}

	.empty-well {
		padding: 36px 20px;
		color: var(--text-muted);
		font-size: 13px;
	}

	.fs-split {
		display: grid;
		grid-template-columns: 245px minmax(0, 1fr);
		flex: 1;
		min-height: 320px;
	}

	.is-expanded .fs-split {
		grid-template-columns: 330px minmax(0, 1fr);
		min-height: 0;
		overflow: hidden;
	}

	.file-list {
		border-right: 1px solid var(--border-hairline);
		overflow-y: auto;
		min-height: 0;
		max-height: 390px;
		padding: 8px;
		display: flex;
		flex-direction: column;
		gap: 2px;
	}

	.is-expanded .file-list {
		max-height: none;
	}

	.file-row {
		width: 100%;
		background: transparent;
		border: none;
		border-radius: var(--radius-md);
		padding: 8px 10px;
		display: flex;
		align-items: center;
		gap: 8px;
		text-align: left;
		transition: background-color 0.1s ease;
	}

	.file-row:hover {
		background: var(--bg-elevated);
	}

	.file-row.selected {
		background: var(--bg-active);
	}

	.status-mark {
		width: 17px;
		height: 17px;
		border-radius: 5px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		font-size: 11px;
		font-weight: 600;
		flex-shrink: 0;
	}

	.mark-a {
		color: var(--viz-emerald);
		background: var(--viz-emerald-bg);
	}

	.mark-m {
		color: var(--viz-amber);
		background: var(--viz-amber-bg);
	}

	.mark-d {
		color: var(--viz-rose);
		background: var(--viz-rose-bg);
	}

	.mark-e {
		color: var(--viz-amber);
		background: var(--viz-amber-bg);
	}

	.file-path {
		flex: 1;
		min-width: 0;
		font-size: 11.5px;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.mini-badge {
		font-size: 10px;
		font-weight: 500;
		padding: 1px 6px;
		border-radius: var(--radius-pill);
		flex-shrink: 0;
	}

	.badge-path {
		background: var(--viz-blue-bg);
		color: var(--viz-blue);
	}

	.badge-eph {
		background: var(--viz-amber-bg);
		color: var(--viz-amber);
	}

	.detail-pane {
		display: flex;
		flex-direction: column;
		min-width: 0;
		min-height: 0;
		overflow: hidden;
		padding: 14px 16px;
		gap: 12px;
	}

	.detail-header {
		display: flex;
		flex-direction: column;
		gap: 6px;
		flex-shrink: 0;
	}

	.detail-title-row {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
	}

	.detail-path {
		font-size: 12.5px;
		color: var(--text-primary);
		word-break: break-all;
	}

	.meta-grid {
		display: flex;
		align-items: center;
		gap: 14px;
		flex-wrap: wrap;
		font-size: 11.5px;
		color: var(--text-muted);
	}

	.sha-wrap {
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}

	.copy-sha {
		background: var(--bg-elevated);
		border: 1px solid var(--border-subtle);
		border-radius: 5px;
		padding: 1px 7px;
		font-family: var(--font-sans);
		font-size: 11px;
		color: var(--text-secondary);
	}

	.copy-sha:hover {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.diff-well {
		flex: 1;
		min-height: 0;
		display: flex;
		flex-direction: column;
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 10px;
		overflow: hidden;
	}

	.diff-viewport {
		flex: 1;
		min-height: 0;
		overflow: auto;
		max-height: 300px;
		padding: 10px 0;
		font-size: 12px;
		line-height: 1.58;
	}

	.is-expanded .diff-viewport {
		max-height: none;
	}

	.diff-row {
		display: flex;
		padding: 0 14px 0 0;
		white-space: pre;
	}

	.diff-ln {
		width: 40px;
		padding-right: 10px;
		text-align: right;
		color: var(--text-muted);
		user-select: none;
		flex-shrink: 0;
		border-right: 1px solid var(--border-hairline);
		margin-right: 12px;
	}

	.diff-add {
		background: rgba(34, 197, 94, 0.11);
		color: var(--viz-emerald);
	}

	.diff-del {
		background: rgba(244, 63, 94, 0.12);
		color: var(--viz-rose);
	}

	.diff-hunk {
		color: var(--viz-blue);
	}

	.diff-ctx {
		color: var(--text-secondary);
	}

	.detail-note {
		padding: 14px;
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 10px;
		font-size: 12.5px;
		line-height: 1.58;
		color: var(--text-secondary);
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.full-sha {
		font-size: 11px;
		color: var(--text-muted);
		word-break: break-all;
	}

	@media (max-width: 780px) {
		.fs-split,
		.is-expanded .fs-split {
			grid-template-columns: 1fr;
		}
		.file-list {
			border-right: none;
			border-bottom: 1px solid var(--border-hairline);
			max-height: 180px;
		}
	}
</style>
