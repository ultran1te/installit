<script lang="ts">
	import type { ForensicTab, RunState, VerdictLevel } from '$lib/types/telemetry';

	interface Props {
		run: RunState;
		onSelectTab?: (tab: ForensicTab) => void;
	}

	let { run, onSelectTab }: Props = $props();

	let copiedCmd = $state(false);

	function verdictMeta(verdict: VerdictLevel | undefined): {
		label: string;
		dot: 'clean' | 'info' | 'warn' | 'danger' | 'accent';
		tone: 'clean' | 'info' | 'warn' | 'danger' | 'neutral';
	} {
		switch (verdict) {
			case 'CLEAN':
				return { label: 'Clean', dot: 'clean', tone: 'clean' };
			case 'LOW_RISK':
				return { label: 'Low risk', dot: 'info', tone: 'info' };
			case 'SUSPICIOUS':
				return { label: 'Suspicious', dot: 'warn', tone: 'warn' };
			case 'MALICIOUS':
				return { label: 'Malicious', dot: 'danger', tone: 'danger' };
			default:
				if (run.status === 'running' || run.status === 'connecting') {
					return { label: 'Running', dot: 'accent', tone: 'neutral' };
				}
				if (run.status === 'error') {
					return { label: 'Error', dot: 'danger', tone: 'danger' };
				}
				if (run.status === 'aborted') {
					return { label: 'Aborted', dot: 'warn', tone: 'warn' };
				}
				return { label: 'Pending', dot: 'info', tone: 'neutral' };
		}
	}

	const verdictInfo = $derived(verdictMeta(run.analysis?.verdict));
	const checks = $derived(run.analysis?.checks ?? null);

	interface CheckCell {
		label: string;
		value: string;
		triggered: boolean;
		dot: 'clean' | 'info' | 'warn' | 'danger';
		tab: ForensicTab;
	}

	const checkCells = $derived.by<CheckCell[]>(() => {
		const shellRc = checks
			? checks.shell_rc_modified
			: run.alerts.some((a) => a.category === 'shell_rc_modified');
		const binariesCount = checks
			? checks.binaries_installed.length
			: (run.fsDiff?.summary.new_binaries_in_path ?? 0);
		const systemdCount = checks
			? checks.systemd_enabled.length
			: run.alerts.filter((a) => a.category === 'systemd_persistence').length;
		const sudoCount = checks
			? checks.sudo_attempts.length
			: run.alerts.filter((a) => a.category === 'sudo_attempt').length;
		const canaryReads = checks
			? checks.canary_reads.length
			: run.fileAccesses.filter((f) => Boolean(f.canary_id)).length;
		const canaryExfil = checks
			? checks.canary_exfiltrated.length
			: run.networkRequests.reduce((acc, req) => acc + req.canary_leaked.length, 0);

		return [
			{
				label: 'Shell RC',
				value: shellRc ? 'Modified' : 'Clean',
				triggered: shellRc,
				dot: shellRc ? 'warn' : 'clean',
				tab: 'fs'
			},
			{
				label: 'Installed binaries',
				value: binariesCount > 0 ? `${binariesCount} in $PATH` : 'None',
				triggered: binariesCount > 0,
				dot: binariesCount > 0 ? 'info' : 'clean',
				tab: 'fs'
			},
			{
				label: 'Systemd',
				value: systemdCount > 0 ? `${systemdCount} enabled` : 'None',
				triggered: systemdCount > 0,
				dot: systemdCount > 0 ? 'danger' : 'clean',
				tab: 'overview'
			},
			{
				label: 'Sudo attempts',
				value: sudoCount > 0 ? `${sudoCount} blocked` : 'None',
				triggered: sudoCount > 0,
				dot: sudoCount > 0 ? 'danger' : 'clean',
				tab: 'processes'
			},
			{
				label: 'Canary reads',
				value: canaryReads > 0 ? `${canaryReads} hit` : '0',
				triggered: canaryReads > 0,
				dot: canaryReads > 0 ? 'danger' : 'clean',
				tab: 'syscalls'
			},
			{
				label: 'Canary exfil',
				value: canaryExfil > 0 ? `${canaryExfil} leaked` : '0',
				triggered: canaryExfil > 0,
				dot: canaryExfil > 0 ? 'danger' : 'clean',
				tab: 'network'
			}
		];
	});

	async function copyCommand(): Promise<void> {
		if (!run.input) return;
		try {
			await navigator.clipboard.writeText(run.input);
			copiedCmd = true;
			setTimeout(() => {
				copiedCmd = false;
			}, 1400);
		} catch {
			// Clipboard unavailable
		}
	}
</script>

<section class="verdict-band" aria-label="Inspection verdict">
	<div class="verdict-top">
		<div class="verdict-header-row">
			<div class="verdict-identity">
				<span class={`status-dot ${verdictInfo.dot}`}></span>
				<h2
					class="verdict-title"
					class:tone-clean={verdictInfo.tone === 'clean'}
					class:tone-info={verdictInfo.tone === 'info'}
					class:tone-warn={verdictInfo.tone === 'warn'}
					class:tone-danger={verdictInfo.tone === 'danger'}
				>
					{verdictInfo.label}
				</h2>
				<span class="score-readout mono tabular">
					{#if run.analysis}
						{run.analysis.score} <span class="score-denom">/ 100</span>
					{:else if run.status === 'running' || run.status === 'connecting'}
						Streaming
					{:else}
						—
					{/if}
				</span>
				<span class="divider" aria-hidden="true">·</span>
				<span class="run-id mono">{run.runId}</span>
			</div>

			<div class="meta-strip mono tabular">
				{#if run.vm}
					<span>{run.vm.id}</span>
					<span class="sep">·</span>
					<span>{run.vm.overlay_mode}</span>
					<span class="sep">·</span>
					<span>{run.vm.tracer_mode}</span>
				{/if}
				{#if run.finished}
					<span class="sep">·</span>
					<span>exit {run.finished.exit_code}</span>
					<span class="sep">·</span>
					<span>{(run.finished.duration_ms / 1000).toFixed(2)}s</span>
					<span class="sep">·</span>
					<span>{run.finished.syscalls_captured.toLocaleString()} syscalls</span>
				{/if}
			</div>
		</div>

		<div class="command-line">
			<code class="cmd-snippet mono">{run.input}</code>
			<button type="button" class="copy-btn" onclick={copyCommand}>
				{copiedCmd ? 'Copied' : 'Copy'}
			</button>
		</div>

		<p class="summary-line">
			{#if run.analysis}
				{run.analysis.summary}
			{:else if run.errors.length > 0}
				{run.errors[run.errors.length - 1].message}
			{:else if run.status === 'running' || run.status === 'connecting'}
				Streaming live PTY, execve process tree, file access, and egress proxy telemetry from ephemeral microVM.
			{:else}
				Inspection ended without a final analysis summary.
			{/if}
		</p>
	</div>

	<div class="checks-strip" role="group" aria-label="Special security checks">
		{#each checkCells as cell (cell.label)}
			<button
				type="button"
				class="check-cell"
				class:triggered={cell.triggered}
				onclick={() => onSelectTab?.(cell.tab)}
				title={`View ${cell.label} details`}
			>
				<span class="check-kicker">{cell.label}</span>
				<span class="check-val mono tabular">
					{#if cell.triggered}
						<span class={`status-dot ${cell.dot}`}></span>
					{/if}
					<span
						class:val-info={cell.triggered && cell.dot === 'info'}
						class:val-warn={cell.triggered && cell.dot === 'warn'}
						class:val-danger={cell.triggered && cell.dot === 'danger'}
					>
						{cell.value}
					</span>
				</span>
			</button>
		{/each}
	</div>
</section>

<style>
	.verdict-band {
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
	}

	.verdict-top {
		padding: 14px 20px;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.verdict-header-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		flex-wrap: wrap;
	}

	.verdict-identity {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
	}

	.verdict-title {
		margin: 0;
		font-size: 15px;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--text-primary);
	}

	.tone-clean {
		color: var(--status-clean);
	}

	.tone-info {
		color: var(--status-info);
	}

	.tone-warn {
		color: var(--status-warn);
	}

	.tone-danger {
		color: var(--status-danger);
	}

	.score-readout {
		font-size: 13px;
		font-weight: 600;
		color: var(--text-primary);
		padding: 1px 7px;
		border-radius: var(--radius-sm);
		background: var(--bg-elevated);
		border: 1px solid var(--border-subtle);
	}

	.score-denom {
		color: var(--text-muted);
		font-weight: 400;
	}

	.divider,
	.sep {
		color: var(--border-strong);
	}

	.run-id {
		font-size: 12px;
		color: var(--text-muted);
	}

	.meta-strip {
		display: flex;
		align-items: center;
		gap: 6px;
		font-size: 11.5px;
		color: var(--text-muted);
		flex-wrap: wrap;
	}

	.command-line {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
	}

	.cmd-snippet {
		flex: 1;
		min-width: 0;
		font-size: 12px;
		color: var(--text-secondary);
		background: var(--bg-canvas);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 4px 9px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.copy-btn {
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 4px 9px;
		font-size: 11.5px;
		color: var(--text-secondary);
		flex-shrink: 0;
	}

	.copy-btn:hover {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.summary-line {
		margin: 0;
		font-size: 12.5px;
		color: var(--text-secondary);
		line-height: 1.5;
	}

	.checks-strip {
		display: grid;
		grid-template-columns: repeat(6, minmax(0, 1fr));
		border-top: 1px solid var(--border-subtle);
	}

	.check-cell {
		appearance: none;
		background: transparent;
		border: none;
		border-right: 1px solid var(--border-subtle);
		padding: 10px 14px;
		text-align: left;
		display: flex;
		flex-direction: column;
		gap: 3px;
		min-width: 0;
	}

	.check-cell:last-child {
		border-right: none;
	}

	.check-cell:hover {
		background: var(--bg-elevated);
	}

	.check-kicker {
		font-size: 11px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.check-val {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		font-weight: 500;
		color: var(--text-muted);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.val-info {
		color: var(--status-info);
	}

	.val-warn {
		color: var(--status-warn);
	}

	.val-danger {
		color: var(--status-danger);
	}

	@media (max-width: 1080px) {
		.checks-strip {
			grid-template-columns: repeat(3, minmax(0, 1fr));
		}

		.check-cell {
			border-bottom: 1px solid var(--border-subtle);
		}
	}

	@media (max-width: 640px) {
		.checks-strip {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}
</style>
