<script lang="ts">
	import type { TerminalChunkEvent } from '$lib/types/telemetry';
	import { renderTerminalChunks, type RenderedTerminalLine } from '$lib/utils/ansiTerminal';

	interface Props {
		chunks: TerminalChunkEvent[];
	}

	let { chunks }: Props = $props();

	let searchQuery = $state('');
	let showTimestamps = $state(false);
	let wrapLines = $state(true);
	let autoScroll = $state(true);
	let copied = $state(false);
	let viewportEl = $state<HTMLDivElement | null>(null);

	const allLines = $derived<RenderedTerminalLine[]>(renderTerminalChunks(chunks));

	const visibleLines = $derived.by<RenderedTerminalLine[]>(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return allLines;
		return allLines.filter((line) => line.text.toLowerCase().includes(q));
	});

	const plainOutput = $derived(allLines.map((line) => line.text).join('\n'));

	$effect(() => {
		const _len = chunks.length;
		if (autoScroll && viewportEl) {
			viewportEl.scrollTop = viewportEl.scrollHeight;
		}
	});

	async function copyOutput(): Promise<void> {
		if (!plainOutput) return;
		try {
			await navigator.clipboard.writeText(plainOutput);
			copied = true;
			setTimeout(() => {
				copied = false;
			}, 1400);
		} catch {
			// Clipboard unavailable
		}
	}
</script>

<div class="term-shell">
	<div class="term-toolbar">
		<div class="toolbar-left">
			<input
				type="search"
				class="filter-input mono"
				placeholder="Filter output..."
				bind:value={searchQuery}
				aria-label="Filter terminal output"
			/>
			<span class="row-count mono tabular">
				{#if searchQuery.trim()}
					{visibleLines.length} / {allLines.length} lines
				{:else}
					{allLines.length} {allLines.length === 1 ? 'line' : 'lines'}
				{/if}
			</span>
		</div>

		<div class="toolbar-right">
			<label class="tool-check">
				<input type="checkbox" bind:checked={showTimestamps} />
				<span>Timestamps</span>
			</label>
			<label class="tool-check">
				<input type="checkbox" bind:checked={wrapLines} />
				<span>Wrap</span>
			</label>
			<label class="tool-check">
				<input type="checkbox" bind:checked={autoScroll} />
				<span>Auto-scroll</span>
			</label>
			<button type="button" class="tool-btn" onclick={copyOutput} disabled={!plainOutput}>
				{copied ? 'Copied' : 'Copy'}
			</button>
		</div>
	</div>

	<div class="term-viewport mono" class:nowrap={!wrapLines} bind:this={viewportEl}>
		{#if chunks.length === 0}
			<div class="term-empty">Waiting for PTY output...</div>
		{:else if visibleLines.length === 0}
			<div class="term-empty">No terminal lines match "{searchQuery}".</div>
		{:else}
			{#each visibleLines as line (line.lineNumber)}
				<div class="term-row">
					<span class="gutter tabular">
						{#if showTimestamps && line.ts}
							<span class="g-ts">{line.ts}</span>
						{/if}
						<span class="g-num">{line.lineNumber}</span>
					</span>
					<span class="line-text">
						{#if line.spans.length === 0}
							{' '}
						{:else}
							{#each line.spans as span, idx (idx)}
								{#if span.css}
									<span style={span.css}>{span.text}</span>
								{:else}
									{span.text}
								{/if}
							{/each}
						{/if}
					</span>
				</div>
			{/each}
		{/if}
	</div>
</div>

<style>
	.term-shell {
		display: flex;
		flex-direction: column;
		background: var(--bg-terminal);
		min-height: 360px;
	}

	.term-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 8px 20px;
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}

	.toolbar-left,
	.toolbar-right {
		display: flex;
		align-items: center;
		gap: 12px;
		flex-wrap: wrap;
	}

	.filter-input {
		width: 220px;
		height: 26px;
		padding: 0 8px;
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-size: 12px;
		color: var(--text-primary);
	}

	.filter-input::placeholder {
		color: var(--text-muted);
	}

	.row-count {
		font-size: 11.5px;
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
		accent-color: var(--accent);
	}

	.tool-btn {
		height: 26px;
		padding: 0 9px;
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-size: 12px;
		color: var(--text-secondary);
	}

	.tool-btn:hover:not(:disabled) {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.term-viewport {
		flex: 1;
		padding: 12px 0;
		font-size: 12px;
		line-height: 1.55;
		color: var(--text-primary);
		max-height: 540px;
		overflow: auto;
	}

	.term-empty {
		padding: 16px 20px;
		color: var(--text-muted);
	}

	.term-row {
		display: flex;
		align-items: baseline;
		padding: 0 20px 0 0;
		min-height: 18.6px;
	}

	.term-row:hover {
		background: rgba(255, 255, 255, 0.02);
	}

	.gutter {
		display: inline-flex;
		align-items: baseline;
		gap: 10px;
		padding: 0 12px 0 16px;
		margin-right: 12px;
		border-right: 1px solid var(--border-subtle);
		color: var(--text-muted);
		font-size: 11px;
		user-select: none;
		flex-shrink: 0;
	}

	.g-ts {
		color: var(--text-muted);
		opacity: 0.85;
	}

	.g-num {
		min-width: 28px;
		text-align: right;
	}

	.line-text {
		white-space: pre-wrap;
		word-break: break-word;
		min-width: 0;
		flex: 1;
	}

	.term-viewport.nowrap .line-text {
		white-space: pre;
		word-break: normal;
	}
</style>
