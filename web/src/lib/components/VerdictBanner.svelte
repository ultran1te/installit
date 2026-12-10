<script lang="ts">
	import type { RunState, VerdictLevel } from '$lib/types/telemetry';

	interface Props {
		run: RunState;
	}

	let { run }: Props = $props();

	const isRunning = $derived(run.status === 'connecting' || run.status === 'running');

	function verdictMeta(verdict: VerdictLevel | undefined): {
		label: string;
		tone: 'clean' | 'info' | 'warn' | 'danger';
	} {
		if (isRunning && !verdict) {
			return { label: 'Analyzing run', tone: 'info' };
		}
		switch (verdict) {
			case 'CLEAN':
				return { label: 'Clean', tone: 'clean' };
			case 'LOW_RISK':
				return { label: 'Low risk', tone: 'info' };
			case 'SUSPICIOUS':
				return { label: 'Suspicious', tone: 'warn' };
			case 'MALICIOUS':
				return { label: 'Malicious', tone: 'danger' };
			default:
				if (run.status === 'error') return { label: 'Error', tone: 'danger' };
				if (run.status === 'aborted') return { label: 'Aborted', tone: 'warn' };
				return { label: 'Completed', tone: 'info' };
		}
	}

	const verdictInfo = $derived(verdictMeta(run.analysis?.verdict));

	const durationLabel = $derived.by(() => {
		if (run.finished) return `${(run.finished.duration_ms / 1000).toFixed(1)}s`;
		if (isRunning) return 'Live';
		return '—';
	});

	interface SignalSegment {
		label: string;
		count: number;
		pct: number;
		colorClass: string;
	}

	const signalSegments = $derived.by<SignalSegment[]>(() => {
		const canaryCount =
			(run.analysis?.checks.canary_reads.length ??
				run.fileAccesses.filter((f) => Boolean(f.canary_id)).length) +
			(run.analysis?.checks.canary_exfiltrated.length ??
				run.networkRequests.reduce((acc, r) => acc + r.canary_leaked.length, 0));

		const persistenceCount =
			(run.analysis?.checks.shell_rc_modified ? 1 : 0) +
			(run.analysis?.checks.systemd_enabled.length ?? 0) +
			(run.analysis?.checks.lingering_processes.length ?? 0);

		const privilegeCount =
			(run.analysis?.checks.sudo_attempts.length ?? 0) +
			run.alerts.filter((a) => a.category === 'obfuscated_exec').length;

		const networkCount = run.networkRequests.filter(
			(r) => r.blocked || r.rate_limited || r.canary_leaked.length > 0
		).length;

		const totalSignals = canaryCount + persistenceCount + privilegeCount + networkCount;

		if (totalSignals === 0) {
			// Calm telemetry breakdown when clean
			const procs = Math.max(1, run.processes.length);
			const net = run.networkRequests.length;
			const fs =
				(run.fsDiff?.created.length ?? 0) +
				(run.fsDiff?.modified.length ?? 0) +
				(run.fsDiff?.deleted.length ?? 0);
			const sum = procs + net + fs;
			return [
				{
					label: 'Processes',
					count: run.processes.length,
					pct: Math.round((procs / sum) * 100),
					colorClass: 'seg-blue'
				},
				{
					label: 'Network',
					count: net,
					pct: Math.round((net / sum) * 100),
					colorClass: 'seg-violet'
				},
				{
					label: 'Filesystem',
					count: fs,
					pct: Math.max(0, 100 - Math.round((procs / sum) * 100) - Math.round((net / sum) * 100)),
					colorClass: 'seg-emerald'
				}
			];
		}

		const raw = [
			{ label: 'Canary', count: canaryCount, colorClass: 'seg-rose' },
			{ label: 'Persistence', count: persistenceCount, colorClass: 'seg-amber' },
			{ label: 'Privilege', count: privilegeCount, colorClass: 'seg-violet' },
			{ label: 'Network', count: networkCount, colorClass: 'seg-blue' }
		];

		return raw.map((item) => ({
			...item,
			pct: item.count > 0 ? Math.max(8, Math.round((item.count / totalSignals) * 100)) : 0
		}));
	});
</script>

<section class="obs-card verdict-card" aria-label="Verdict and telemetry summary">
	<div class="verdict-head">
		<div class="verdict-title-wrap">
			<span class={`verdict-emblem tone-${verdictInfo.tone}`} aria-hidden="true">
				{#if verdictInfo.tone === 'clean'}
					<svg width="14" height="14" viewBox="0 0 14 14" fill="none">
						<path
							d="M3 7.25L5.75 10L11 4.25"
							stroke="currentColor"
							stroke-width="1.7"
							stroke-linecap="round"
							stroke-linejoin="round"
						/>
					</svg>
				{:else if verdictInfo.tone === 'danger'}
					<svg width="14" height="14" viewBox="0 0 14 14" fill="none">
						<path
							d="M7 3.25V7.5M7 10.25H7.01"
							stroke="currentColor"
							stroke-width="1.8"
							stroke-linecap="round"
						/>
					</svg>
				{:else if verdictInfo.tone === 'warn'}
					<svg width="14" height="14" viewBox="0 0 14 14" fill="none">
						<path
							d="M7 2.5L12 11.25H2L7 2.5Z"
							stroke="currentColor"
							stroke-width="1.35"
							stroke-linejoin="round"
						/>
					</svg>
				{:else}
					<svg width="14" height="14" viewBox="0 0 14 14" fill="none">
						<circle cx="7" cy="7" r="4.5" stroke="currentColor" stroke-width="1.4" />
					</svg>
				{/if}
			</span>
			<h2 class="verdict-name">{verdictInfo.label}</h2>
		</div>
		<span class="verdict-caption">{isRunning ? 'Live telemetry' : 'Final verdict'}</span>
	</div>

	<div class="metrics-grid">
		<div class="metric-cell">
			<span class="metric-label">Risk score</span>
			<span class={`metric-val tabular tone-ink-${verdictInfo.tone}`}>
				{#if run.analysis}
					{run.analysis.score}<span class="metric-sub">/100</span>
				{:else}
					—
				{/if}
			</span>
		</div>
		<div class="metric-cell">
			<span class="metric-label">Duration</span>
			<span class="metric-val tabular">{durationLabel}</span>
		</div>
		<div class="metric-cell">
			<span class="metric-label">Processes</span>
			<span class="metric-val tabular">{run.processes.length}</span>
		</div>
		<div class="metric-cell">
			<span class="metric-label">Network</span>
			<span class="metric-val tabular">{run.networkRequests.length}</span>
		</div>
	</div>

	<div class="signal-bar-wrap">
		<div class="signal-bar" aria-hidden="true">
			{#each signalSegments.filter((s) => s.pct > 0) as seg (seg.label)}
				<span class={`bar-seg ${seg.colorClass}`} style={`flex-grow: ${seg.pct}`}></span>
			{/each}
		</div>

		<div class="signal-legend tabular">
			{#each signalSegments as seg (seg.label)}
				<span class="legend-item">
					<span class={`legend-sq ${seg.colorClass}`}></span>
					<span class="legend-name">{seg.label}</span>
					<span class="legend-val mono">{seg.count}</span>
				</span>
			{/each}
		</div>
	</div>

	{#if run.analysis?.summary}
		<p class="verdict-summary">{run.analysis.summary}</p>
	{:else if run.errors.length > 0}
		<p class="verdict-summary err-text">{run.errors[run.errors.length - 1].message}</p>
	{/if}
</section>

<style>
	.verdict-card {
		padding: 18px 20px;
		gap: 16px;
	}

	.verdict-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}

	.verdict-title-wrap {
		display: flex;
		align-items: center;
		gap: 9px;
	}

	.verdict-emblem {
		width: 24px;
		height: 24px;
		border-radius: 7px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		border: 1px solid var(--border-subtle);
		background: var(--bg-elevated);
	}

	.verdict-emblem.tone-clean {
		color: var(--viz-emerald);
		background: var(--viz-emerald-bg);
		border-color: var(--viz-emerald-border);
	}

	.verdict-emblem.tone-info {
		color: var(--viz-blue);
		background: var(--viz-blue-bg);
		border-color: var(--viz-blue-border);
	}

	.verdict-emblem.tone-warn {
		color: var(--viz-amber);
		background: var(--viz-amber-bg);
		border-color: var(--viz-amber-border);
	}

	.verdict-emblem.tone-danger {
		color: var(--viz-rose);
		background: var(--viz-rose-bg);
		border-color: var(--viz-rose-border);
	}

	.verdict-name {
		margin: 0;
		font-size: 15px;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--text-primary);
	}

	.verdict-caption {
		font-size: 12px;
		color: var(--text-muted);
	}

	.metrics-grid {
		display: grid;
		grid-template-columns: repeat(4, minmax(0, 1fr));
		gap: 12px;
	}

	.metric-cell {
		display: flex;
		flex-direction: column;
		gap: 4px;
	}

	.metric-label {
		font-size: 11.5px;
		color: var(--text-muted);
	}

	.metric-val {
		font-size: 18px;
		font-weight: 600;
		letter-spacing: -0.02em;
		line-height: 1.2;
		color: var(--text-primary);
	}

	.metric-sub {
		font-size: 12px;
		font-weight: 400;
		color: var(--text-muted);
		margin-left: 1px;
	}

	.tone-ink-danger {
		color: var(--viz-rose);
	}

	.tone-ink-warn {
		color: var(--viz-amber);
	}

	.tone-ink-info {
		color: var(--viz-blue);
	}

	.tone-ink-clean {
		color: var(--viz-emerald);
	}

	.signal-bar-wrap {
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	.signal-bar {
		display: flex;
		gap: 3px;
		height: 5px;
		width: 100%;
		border-radius: 99px;
		overflow: hidden;
		background: var(--bg-track);
	}

	.bar-seg {
		height: 100%;
		border-radius: 99px;
		min-width: 6px;
	}

	.seg-rose {
		background: var(--viz-rose);
	}

	.seg-amber {
		background: var(--viz-amber);
	}

	.seg-violet {
		background: var(--viz-violet);
	}

	.seg-blue {
		background: var(--viz-blue);
	}

	.seg-emerald {
		background: var(--viz-emerald);
	}

	.signal-legend {
		display: flex;
		align-items: center;
		gap: 14px;
		flex-wrap: wrap;
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.legend-item {
		display: inline-flex;
		align-items: center;
		gap: 5px;
	}

	.legend-sq {
		width: 7px;
		height: 7px;
		border-radius: 2px;
		flex-shrink: 0;
	}

	.legend-name {
		color: var(--text-muted);
	}

	.legend-val {
		color: var(--text-secondary);
	}

	.verdict-summary {
		margin: 0;
		padding-top: 12px;
		border-top: 1px solid var(--border-hairline);
		font-size: 12.5px;
		line-height: 1.58;
		color: var(--text-secondary);
	}

	.verdict-summary.err-text {
		color: var(--viz-rose);
	}

	@media (max-width: 560px) {
		.metrics-grid {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}
</style>
