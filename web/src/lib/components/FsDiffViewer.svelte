<script lang="ts">
	import type { FsDiffEvent } from '$lib/types/telemetry';

	interface Props {
		diff: FsDiffEvent | null;
	}

	type ChangeKind = 'A' | 'M' | 'D';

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
	}

	let { diff }: Props = $props();

	let filterKind = $state<'ALL' | ChangeKind>('ALL');
	let selectedKey = $state<string | null>(null);
	let copiedHash = $state(false);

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
		for (const f of diff.created) {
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

	const filteredItems = $derived.by(() => {
		if (filterKind === 'ALL') return allItems;
		return allItems.filter((item) => item.kind === filterKind);
	});

	const selectedItem = $derived.by<UnifiedFsItem | null>(() => {
		if (filteredItems.length === 0) return null;
		if (selectedKey) {
			const found = filteredItems.find((i) => i.key === selectedKey);
			if (found) return found;
		}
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

<div class="fs-shell">
	<div class="fs-toolbar">
		<div class="toolbar-left">
			<span class="kicker">Upperdir diff</span>
			{#if diff}
				<span class="meta mono">{diff.mode}</span>
				<span class="meta mono tabular">
					+{diff.summary.created_count} · ~{diff.summary.modified_count} · -{diff.summary.deleted_count}
				</span>
			{/if}
		</div>

		<div class="filter-group">
			<button
				type="button"
				class="f-btn"
				class:active={filterKind === 'ALL'}
				onclick={() => (filterKind = 'ALL')}
			>
				All ({allItems.length})
			</button>
			<button
				type="button"
				class="f-btn mono"
				class:active={filterKind === 'A'}
				onclick={() => (filterKind = 'A')}
			>
				A ({diff?.created.length ?? 0})
			</button>
			<button
				type="button"
				class="f-btn mono"
				class:active={filterKind === 'M'}
				onclick={() => (filterKind = 'M')}
			>
				M ({diff?.modified.length ?? 0})
			</button>
			<button
				type="button"
				class="f-btn mono"
				class:active={filterKind === 'D'}
				onclick={() => (filterKind = 'D')}
			>
				D ({diff?.deleted.length ?? 0})
			</button>
		</div>
	</div>

	{#if !diff}
		<div class="empty-state">OverlayFS diff will appear once execution completes.</div>
	{:else if allItems.length === 0}
		<div class="empty-state">No filesystem modifications detected in upperdir.</div>
	{:else}
		<div class="fs-split">
			<div class="file-list" role="listbox" aria-label="Changed files">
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
							class="git-flag mono"
							class:flag-a={item.kind === 'A'}
							class:flag-m={item.kind === 'M'}
							class:flag-d={item.kind === 'D'}
						>
							{item.kind}
						</span>
						<span class="file-path mono" title={item.path}>{item.path}</span>
						{#if item.inPath && item.executable}
							<span class="path-tag mono">PATH</span>
						{/if}
					</button>
				{/each}
			</div>

			<div class="detail-pane">
				{#if selectedItem}
					<div class="detail-header">
						<div class="detail-title-row">
							<span
								class="git-flag mono"
								class:flag-a={selectedItem.kind === 'A'}
								class:flag-m={selectedItem.kind === 'M'}
								class:flag-d={selectedItem.kind === 'D'}
							>
								{selectedItem.kind}
							</span>
							<code class="detail-path mono">{selectedItem.path}</code>
							{#if selectedItem.inPath && selectedItem.executable}
								<span class="tag tag-info">Executable in $PATH</span>
							{:else if selectedItem.executable}
								<span class="tag">Executable</span>
							{/if}
						</div>

						<div class="meta-grid mono tabular">
							{#if selectedItem.kind === 'A'}
								<span>Mode: {selectedItem.mode ?? '—'}</span>
								<span>Size: {formatSize(selectedItem.size)}</span>
								{#if selectedItem.sha256}
									<span class="sha-wrap">
										SHA-256: {selectedItem.sha256.slice(0, 24)}…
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
									Size: {formatSize(selectedItem.sizeBefore)} → {formatSize(selectedItem.sizeAfter)}
								</span>
							{:else}
								<span>Removed from upperdir</span>
							{/if}
						</div>
					</div>

					{#if selectedItem.diffText}
						<div class="diff-viewport mono">
							{#each selectedItem.diffText.split('\n') as line, idx (idx)}
								{@const kind = diffLineKind(line)}
								<div class={`diff-row diff-${kind}`}>
									<span class="diff-ln tabular">{idx + 1}</span>
									<span class="diff-code">{line}</span>
								</div>
							{/each}
						</div>
					{:else if selectedItem.kind === 'A'}
						<div class="detail-note">
							New {selectedItem.executable ? 'executable binary' : 'file'} created during execution.
							{#if selectedItem.sha256}
								<div class="full-sha mono">sha256: {selectedItem.sha256}</div>
							{/if}
						</div>
					{:else}
						<div class="detail-note">No text diff available for this entry.</div>
					{/if}
				{/if}
			</div>
		</div>
	{/if}
</div>

<style>
	.fs-shell {
		display: flex;
		flex-direction: column;
		background: var(--bg-surface);
	}

	.fs-toolbar {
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

	.filter-group {
		display: inline-flex;
		gap: 4px;
	}

	.f-btn {
		background: transparent;
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 2px 8px;
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.f-btn:hover {
		border-color: var(--border-default);
		color: var(--text-primary);
	}

	.f-btn.active {
		background: var(--bg-active);
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.empty-state {
		padding: 28px 20px;
		color: var(--text-muted);
		font-size: 12.5px;
	}

	.fs-split {
		display: grid;
		grid-template-columns: 300px minmax(0, 1fr);
		min-height: 360px;
	}

	.file-list {
		border-right: 1px solid var(--border-subtle);
		overflow-y: auto;
		max-height: 480px;
	}

	.file-row {
		width: 100%;
		background: transparent;
		border: none;
		border-bottom: 1px solid var(--border-subtle);
		border-left: 2px solid transparent;
		padding: 8px 12px 8px 14px;
		display: flex;
		align-items: center;
		gap: 8px;
		text-align: left;
	}

	.file-row:hover {
		background: var(--bg-elevated);
	}

	.file-row.selected {
		background: var(--bg-active);
		border-left-color: var(--accent);
	}

	.git-flag {
		font-size: 11px;
		font-weight: 600;
		width: 14px;
		text-align: center;
		flex-shrink: 0;
	}

	.flag-a {
		color: var(--status-clean);
	}

	.flag-m {
		color: var(--status-warn);
	}

	.flag-d {
		color: var(--status-danger);
	}

	.file-path {
		flex: 1;
		min-width: 0;
		font-size: 12px;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.path-tag {
		font-size: 10px;
		font-weight: 600;
		padding: 1px 4px;
		border-radius: 3px;
		background: var(--status-info-bg);
		border: 1px solid var(--status-info-border);
		color: var(--status-info);
		flex-shrink: 0;
	}

	.detail-pane {
		display: flex;
		flex-direction: column;
		min-width: 0;
		background: var(--bg-terminal);
	}

	.detail-header {
		padding: 12px 18px;
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		display: flex;
		flex-direction: column;
		gap: 6px;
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
		gap: 16px;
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
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: 3px;
		padding: 1px 6px;
		font-family: var(--font-sans);
		font-size: 11px;
		color: var(--text-secondary);
	}

	.copy-sha:hover {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.diff-viewport {
		flex: 1;
		overflow: auto;
		max-height: 400px;
		padding: 8px 0;
		font-size: 12px;
		line-height: 1.55;
	}

	.diff-row {
		display: flex;
		padding: 0 16px 0 0;
		white-space: pre;
	}

	.diff-ln {
		width: 44px;
		padding-right: 10px;
		text-align: right;
		color: var(--text-muted);
		user-select: none;
		flex-shrink: 0;
		border-right: 1px solid var(--border-subtle);
		margin-right: 12px;
	}

	.diff-add {
		background: var(--status-clean-bg);
		color: var(--status-clean);
	}

	.diff-del {
		background: var(--status-danger-bg);
		color: var(--status-danger);
	}

	.diff-hunk {
		color: var(--status-info);
	}

	.diff-ctx {
		color: var(--text-secondary);
	}

	.detail-note {
		padding: 18px;
		font-size: 12.5px;
		color: var(--text-secondary);
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.full-sha {
		font-size: 11.5px;
		color: var(--text-muted);
		word-break: break-all;
	}

	@media (max-width: 860px) {
		.fs-split {
			grid-template-columns: 1fr;
		}
		.file-list {
			border-right: none;
			border-bottom: 1px solid var(--border-subtle);
			max-height: 200px;
		}
	}
</style>
