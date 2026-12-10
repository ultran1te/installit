<script lang="ts">
	import type { TerminalChunkEvent } from '$lib/types/telemetry';
	import { renderTerminalChunks, type RenderedTerminalLine } from '$lib/utils/ansiTerminal';

	interface Props {
		chunks: TerminalChunkEvent[];
		streaming?: boolean;
		expanded?: boolean;
		onExpand?: () => void;
	}

	let { chunks, streaming = false, expanded = false, onExpand }: Props = $props();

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

<div class="term-card" class:is-expanded={expanded}>
	<div class="obs-card-head">
		<div class="obs-card-title-group">
			<span class="obs-card-icon" aria-hidden="true">
				<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
					<rect x="1.5" y="2.25" width="12" height="10.5" rx="2" stroke="currentColor" stroke-width="1.25" />
					<path
						d="M4.25 5.5L6.75 7.5L4.25 9.5M7.75 9.5H10.5"
						stroke="currentColor"
						stroke-width="1.25"
						stroke-linecap="round"
						stroke-linejoin="round"
					/>
				</svg>
			</span>
			<h3 class="obs-card-title">Terminal logs</h3>
			<span class="obs-card-count tabular">{allLines.length}</span>
			{#if streaming}
				<span class="pill-badge pill-info">
					<span class="status-dot info live-blink"></span>
					Live
				</span>
			{/if}
		</div>

		<div class="obs-card-actions">
			{#if expanded}
				<input
					type="search"
					class="filter-input mono"
					placeholder="Filter output…"
					bind:value={searchQuery}
					aria-label="Filter terminal output"
				/>
				<label class="tool-check">
					<input type="checkbox" bind:checked={showTimestamps} />
					<span>Timestamps</span>
				</label>
				<label class="tool-check">
					<input type="checkbox" bind:checked={autoScroll} />
					<span>Auto-scroll</span>
				</label>
			{/if}
			<label class="tool-check">
				<input type="checkbox" bind:checked={wrapLines} />
				<span>Wrap</span>
			</label>
			<button type="button" class="icon-pill-btn" onclick={copyOutput} disabled={!plainOutput}>
				{copied ? 'Copied' : 'Copy'}
			</button>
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

	<div class="term-well-wrap">
		<div class="term-viewport mono" class:nowrap={!wrapLines} bind:this={viewportEl}>
			{#if chunks.length === 0}
				<div class="term-empty">Waiting for PTY output…</div>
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
</div>

<style>
	.term-card {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}

	.live-blink {
		animation: term-blink 1.2s ease-in-out infinite;
	}

	@keyframes term-blink {
		0%,
		100% {
			opacity: 1;
		}
		50% {
			opacity: 0.3;
		}
	}

	.filter-input {
		width: 200px;
		height: 28px;
		padding: 0 10px;
		background: var(--bg-well);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: 12px;
		color: var(--text-primary);
	}

	.filter-input::placeholder {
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

	.term-well-wrap {
		flex: 1;
		min-height: 0;
		padding: 12px 14px 14px;
		display: flex;
		flex-direction: column;
	}

	.term-viewport {
		flex: 1;
		min-height: 310px;
		max-height: 375px;
		overflow: auto;
		padding: 12px 0;
		font-size: 12px;
		line-height: 1.58;
		color: var(--text-primary);
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 10px;
	}

	.is-expanded .term-viewport {
		max-height: none;
		min-height: 0;
		font-size: 12.5px;
	}

	.term-empty {
		padding: 16px 18px;
		color: var(--text-muted);
	}

	.term-row {
		display: flex;
		align-items: baseline;
		padding: 0 16px 0 0;
		min-height: 19px;
	}

	.term-row:hover {
		background: rgba(255, 255, 255, 0.025);
	}

	.gutter {
		display: inline-flex;
		align-items: baseline;
		gap: 10px;
		padding: 0 11px 0 14px;
		margin-right: 12px;
		border-right: 1px solid var(--border-hairline);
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
		min-width: 24px;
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
