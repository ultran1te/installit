<script lang="ts">
	import type { RunState } from '$lib/types/telemetry';

	export type ForensicCardId =
		| 'detections'
		| 'processes'
		| 'network'
		| 'fs'
		| 'terminal'
		| 'syscalls';

	interface Props {
		run: RunState;
		onJumpToCard?: (cardId: ForensicCardId) => void;
	}

	let { run, onJumpToCard }: Props = $props();

	interface PostureRow {
		label: string;
		value: string;
		triggered: boolean;
		color: 'violet' | 'emerald' | 'amber' | 'rose' | 'blue';
		target: ForensicCardId;
		tiles: number;
	}

	const checks = $derived(run.analysis?.checks ?? null);

	const postureRows = $derived.by<PostureRow[]>(() => {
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
		const ephemeralCount =
			run.fsDiff?.ephemeral?.length ?? run.fsDiff?.summary.ephemeral_count ?? 0;

		const rows: PostureRow[] = [
			{
				label: 'Shell RC',
				value: shellRc ? 'Modified' : 'Clean',
				triggered: shellRc,
				color: 'amber',
				target: 'fs',
				tiles: shellRc ? 8 : 0
			},
			{
				label: 'Installed binaries',
				value: binariesCount > 0 ? `${binariesCount} in $PATH` : 'None',
				triggered: binariesCount > 0,
				color: 'blue',
				target: 'fs',
				tiles: binariesCount > 0 ? Math.min(10, binariesCount * 4) : 0
			},
			{
				label: 'Systemd',
				value: systemdCount > 0 ? `${systemdCount} enabled` : 'None',
				triggered: systemdCount > 0,
				color: 'amber',
				target: 'processes',
				tiles: systemdCount > 0 ? Math.min(10, systemdCount * 6) : 0
			},
			{
				label: 'Sudo attempts',
				value: sudoCount > 0 ? `${sudoCount} blocked` : 'None',
				triggered: sudoCount > 0,
				color: 'rose',
				target: 'processes',
				tiles: sudoCount > 0 ? Math.min(10, sudoCount * 6) : 0
			},
			{
				label: 'Canary reads',
				value: canaryReads > 0 ? `${canaryReads} hit` : '0',
				triggered: canaryReads > 0,
				color: 'violet',
				target: 'syscalls',
				tiles: canaryReads > 0 ? Math.min(14, canaryReads * 4) : 0
			},
			{
				label: 'Canary exfil',
				value: canaryExfil > 0 ? `${canaryExfil} leaked` : '0',
				triggered: canaryExfil > 0,
				color: 'rose',
				target: 'network',
				tiles: canaryExfil > 0 ? Math.min(16, canaryExfil * 10) : 0
			}
		];

		if (ephemeralCount > 0) {
			rows.push({
				label: 'Ephemeral files',
				value: `${ephemeralCount} dropped`,
				triggered: true,
				color: 'amber',
				target: 'fs',
				tiles: Math.min(8, ephemeralCount * 4)
			});
		}

		return rows;
	});

	const triggeredCount = $derived(postureRows.filter((r) => r.triggered).length);

	// Build a crisp 72-tile micro-matrix (12 columns x 6 rows) visualizing footprint & risk posture
	interface MicroTile {
		idx: number;
		tone: 'rose' | 'amber' | 'violet' | 'blue' | 'emerald' | 'empty';
		label: string;
	}

	const microTiles = $derived.by<MicroTile[]>(() => {
		const TOTAL = 72;
		const list: MicroTile[] = [];

		// Fill triggered security signal tiles first
		for (const row of postureRows) {
			for (let i = 0; i < row.tiles && list.length < TOTAL; i++) {
				list.push({
					idx: list.length,
					tone: row.color,
					label: `${row.label}: ${row.value}`
				});
			}
		}

		// Add subtle baseline sandbox activity tiles (processes & clean network/fs)
		const baselineCount = Math.min(
			TOTAL - list.length,
			Math.max(4, Math.min(18, run.processes.length + run.networkRequests.length))
		);
		for (let i = 0; i < baselineCount && list.length < TOTAL; i++) {
			list.push({
				idx: list.length,
				tone: triggeredCount === 0 ? 'emerald' : 'blue',
				label: 'Sandbox telemetry activity'
			});
		}

		// Remaining quiet empty headroom tiles
		while (list.length < TOTAL) {
			list.push({
				idx: list.length,
				tone: 'empty',
				label: 'Clean headroom'
			});
		}

		return list;
	});

	const hasFsChanges = $derived(
		Boolean(
			run.fsDiff &&
				(run.fsDiff.created.length > 0 ||
					run.fsDiff.modified.length > 0 ||
					run.fsDiff.deleted.length > 0 ||
					(run.fsDiff.ephemeral?.length ?? 0) > 0)
		)
	);
</script>

<section class="obs-card posture-card" aria-label="Security posture matrix">
	<div class="posture-head">
		<h2 class="obs-card-title">Security posture</h2>
		<span class="posture-meta mono tabular">
			{#if triggeredCount > 0}
				{triggeredCount} of {postureRows.length} triggered
			{:else}
				All {postureRows.length} checks clean
			{/if}
		</span>
	</div>

	<div class="posture-body">
		<!-- Micro-tile footprint & risk grid -->
		<div class="tile-grid-wrap">
			<div class="tile-grid" aria-hidden="true">
				{#each microTiles as tile (tile.idx)}
					<span class={`m-tile tile-${tile.tone}`} title={tile.label}></span>
				{/each}
			</div>
			<div class="threshold-line" aria-hidden="true"></div>
		</div>

		<!-- Right-aligned clickable posture legend -->
		<ul class="posture-list">
			{#each postureRows as row (row.label)}
				<li>
					<button
						type="button"
						class="posture-row"
						class:is-triggered={row.triggered}
						onclick={() => onJumpToCard?.(row.target)}
						title={`Jump to ${row.label} telemetry`}
					>
						<span class={`sq-dot ${row.triggered ? `sq-${row.color}` : 'sq-muted'}`}></span>
						<span class="row-label">{row.label}</span>
						<span class={`row-val mono tabular ${row.triggered ? `val-${row.color}` : ''}`}>
							{row.value}
						</span>
					</button>
				</li>
			{/each}
		</ul>
	</div>

	<div class="posture-foot">
		<span class="foot-hint">Select any check to jump to telemetry</span>
		{#if hasFsChanges && onJumpToCard}
			<button type="button" class="icon-pill-btn" onclick={() => onJumpToCard('fs')}>
				Inspect diff
			</button>
		{/if}
	</div>
</section>

<style>
	.posture-card {
		padding: 18px 20px 15px;
		gap: 15px;
	}

	.posture-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}

	.posture-meta {
		font-size: 12px;
		color: var(--text-muted);
	}

	.posture-body {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(175px, 0.92fr);
		gap: 18px;
		align-items: center;
	}

	.tile-grid-wrap {
		position: relative;
		padding: 6px 0;
	}

	.tile-grid {
		display: grid;
		grid-template-columns: repeat(12, minmax(0, 1fr));
		gap: 4px;
	}

	.m-tile {
		aspect-ratio: 1;
		border-radius: 3px;
		background: rgba(255, 255, 255, 0.045);
		border: 1px solid rgba(255, 255, 255, 0.03);
	}

	.tile-rose {
		background: var(--viz-rose);
		border-color: rgba(255, 255, 255, 0.14);
	}

	.tile-amber {
		background: var(--viz-amber);
		border-color: rgba(255, 255, 255, 0.14);
	}

	.tile-violet {
		background: var(--viz-violet);
		border-color: rgba(255, 255, 255, 0.14);
	}

	.tile-blue {
		background: var(--viz-blue);
		border-color: rgba(255, 255, 255, 0.14);
	}

	.tile-emerald {
		background: var(--viz-emerald);
		border-color: rgba(255, 255, 255, 0.14);
	}

	.threshold-line {
		position: absolute;
		left: 0;
		right: 0;
		bottom: 24%;
		border-bottom: 1px dashed rgba(245, 158, 11, 0.32);
		pointer-events: none;
	}

	.posture-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 3px;
	}

	.posture-row {
		width: 100%;
		background: transparent;
		border: none;
		border-radius: 6px;
		padding: 4px 6px;
		display: flex;
		align-items: center;
		gap: 7px;
		text-align: left;
		transition: background-color 0.12s ease;
	}

	.posture-row:hover {
		background: var(--bg-elevated);
	}

	.sq-dot {
		width: 7px;
		height: 7px;
		border-radius: 2px;
		flex-shrink: 0;
	}

	.sq-muted {
		background: transparent;
		border: 1px solid rgba(255, 255, 255, 0.22);
	}

	.sq-rose {
		background: var(--viz-rose);
	}

	.sq-amber {
		background: var(--viz-amber);
	}

	.sq-violet {
		background: var(--viz-violet);
	}

	.sq-blue {
		background: var(--viz-blue);
	}

	.sq-emerald {
		background: var(--viz-emerald);
	}

	.row-label {
		font-size: 12px;
		color: var(--text-secondary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.posture-row.is-triggered .row-label {
		color: var(--text-primary);
	}

	.row-val {
		margin-left: auto;
		font-size: 11.5px;
		color: var(--text-muted);
		white-space: nowrap;
	}

	.val-rose {
		color: var(--viz-rose);
	}

	.val-amber {
		color: var(--viz-amber);
	}

	.val-violet {
		color: var(--viz-violet);
	}

	.val-blue {
		color: var(--viz-blue);
	}

	.val-emerald {
		color: var(--viz-emerald);
	}

	.posture-foot {
		padding-top: 12px;
		border-top: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}

	.foot-hint {
		font-size: 11.5px;
		color: var(--text-muted);
	}

	@media (max-width: 560px) {
		.posture-body {
			grid-template-columns: 1fr;
		}
	}
</style>
