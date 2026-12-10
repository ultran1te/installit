<script lang="ts">
	import type { ProcessExecEvent, RunState } from '$lib/types/telemetry';
	import type { ForensicCardId } from '$lib/components/PostureMatrix.svelte';

	interface Props {
		run: RunState;
		expanded?: boolean;
		onExpand?: () => void;
		onJumpToCard?: (cardId: ForensicCardId) => void;
	}

	let { run, expanded = false, onExpand, onJumpToCard }: Props = $props();

	type LaneKey = 'processes' | 'network' | 'files' | 'detections';
	type ScaleMode = 'time' | 'sequence';
	type Tone = 'blue' | 'amber' | 'violet' | 'rose' | 'emerald';

	interface RawTimelineEvent {
		id: string;
		lane: LaneKey;
		label: string;
		title: string;
		summary: string;
		meta: string[];
		offsetMs: number;
		seqOrder: number;
		naturalSpanMs: number;
		tone: Tone;
		correlate: boolean;
		targetCard: ForensicCardId;
	}

	interface PlacedPill {
		id: string;
		lane: LaneKey;
		subRow: number;
		leftPct: number;
		widthPct: number;
		label: string;
		tone: Tone;
		correlate: boolean;
		events: RawTimelineEvent[];
		isCluster: boolean;
	}

	let scaleMode = $state<ScaleMode>('time');
	let zoom = $state<number>(1);
	let hoveredPill = $state<PlacedPill | null>(null);
	let pinnedPill = $state<PlacedPill | null>(null);
	let hiddenLanes = $state<Record<LaneKey, boolean>>({
		processes: false,
		network: false,
		files: false,
		detections: false
	});

	$effect(() => {
		const _runId = run.runId;
		pinnedPill = null;
		hoveredPill = null;
		scaleMode = 'time';
		zoom = 1;
	});

	function handleTimelineKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape' && pinnedPill) {
			event.preventDefault();
			event.stopPropagation();
			pinnedPill = null;
			hoveredPill = null;
		}
	}

	function setScaleMode(next: ScaleMode): void {
		scaleMode = next;
		pinnedPill = null;
		hoveredPill = null;
	}

	function setZoom(next: number): void {
		zoom = next;
		pinnedPill = null;
		hoveredPill = null;
	}

	const activePopover = $derived(pinnedPill ?? hoveredPill);
	const isRunning = $derived(run.status === 'connecting' || run.status === 'running');
	const zoomLevels = $derived(expanded ? [1, 2, 4, 8] : [1, 2, 4]);

	function parseMs(iso: string | null | undefined): number | null {
		if (!iso) return null;
		const t = Date.parse(iso);
		return Number.isNaN(t) ? null : t;
	}

	function basename(pathStr: string): string {
		const idx = pathStr.lastIndexOf('/');
		return idx >= 0 ? pathStr.slice(idx + 1) : pathStr;
	}

	function formatSec(ms: number): string {
		if (ms <= 0) return '0s';
		if (ms < 1000) return `${Math.round(ms)}ms`;
		if (ms < 10000) return `${(ms / 1000).toFixed(2).replace(/\.?0+$/, '')}s`;
		return `${(ms / 1000).toFixed(1)}s`;
	}

	function isInternalWrapperExec(proc: ProcessExecEvent): boolean {
		const bin = basename(proc.binary);
		const cmd = proc.argv.join(' ');
		if (bin === 'unshare' && (cmd.includes('chroot') || cmd.includes('-m'))) return true;
		if (bin === 'chroot' && (cmd.includes('--userspec') || cmd.includes('/merged'))) return true;
		if (bin === 'bash' && cmd.includes('cd "$HOME"') && cmd.includes('exec "$@"')) return true;
		return false;
	}

	function laneUnit(lane: LaneKey): string {
		switch (lane) {
			case 'processes':
				return 'procs';
			case 'network':
				return 'reqs';
			case 'files':
				return 'files';
			case 'detections':
				return 'alerts';
		}
	}

	function highestTone(events: RawTimelineEvent[]): Tone {
		if (events.some((e) => e.tone === 'rose')) return 'rose';
		if (events.some((e) => e.tone === 'amber')) return 'amber';
		if (events.some((e) => e.tone === 'violet')) return 'violet';
		if (events.some((e) => e.tone === 'blue')) return 'blue';
		return 'emerald';
	}

	const rawTimeline = $derived.by(() => {
		const allTimestamps: number[] = [];
		const startParsed = parseMs(run.startedAt);
		if (startParsed !== null) allTimestamps.push(startParsed);

		const filteredProcs = run.processes.filter((p) => !isInternalWrapperExec(p));
		const procs = filteredProcs.length > 0 ? filteredProcs : run.processes;

		for (const p of procs) {
			const t = parseMs(p.ts);
			if (t !== null) allTimestamps.push(t);
		}
		for (const n of run.networkRequests) {
			const t = parseMs(n.ts);
			if (t !== null) allTimestamps.push(t);
		}
		for (const f of run.fileAccesses) {
			const t = parseMs(f.ts);
			if (t !== null) allTimestamps.push(t);
		}
		for (const a of run.alerts) {
			const t = parseMs(a.ts);
			if (t !== null) allTimestamps.push(t);
		}
		const finParsed = parseMs(run.finishedAt ?? run.finished?.ts);
		if (finParsed !== null) allTimestamps.push(finParsed);

		const minTs = allTimestamps.length > 0 ? Math.min(...allTimestamps) : Date.now();
		const maxTs = allTimestamps.length > 0 ? Math.max(...allTimestamps) : minTs + 1000;
		const wallSpan = Math.max(0, maxTs - minTs);
		const reportedDuration = run.finished?.duration_ms ?? 0;
		const totalMs = Math.max(reportedDuration, wallSpan, 1000);

		const toOffset = (ts: string | undefined, idx: number, count: number): number => {
			const parsed = parseMs(ts);
			if (parsed !== null && wallSpan > 20) {
				const raw = Math.max(0, parsed - minTs);
				return reportedDuration > 0 && wallSpan > 0
					? Math.min(totalMs, (raw / wallSpan) * totalMs)
					: Math.min(totalMs, raw);
			}
			return count <= 1 ? totalMs * 0.15 : (idx / Math.max(1, count)) * totalMs * 0.86;
		};

		const events: RawTimelineEvent[] = [];

		// 1. Processes
		const procLimit = expanded ? 120 : 48;
		const procSlice = procs.slice(0, procLimit);
		procSlice.forEach((p, idx) => {
			const off = toOffset(p.ts, idx, procSlice.length);
			const nextOff =
				idx + 1 < procSlice.length ? toOffset(procSlice[idx + 1].ts, idx + 1, procSlice.length) : off;
			const spanMs = Math.max(0, Math.min(totalMs * 0.14, nextOff - off));
			const cmdStr = p.argv.join(' ');
			const isShim = p.binary.includes('installit-shims');
			const isSuspicious =
				isShim ||
				cmdStr.includes('base64') ||
				cmdStr.includes('sudo') ||
				cmdStr.includes('systemctl');

			events.push({
				id: `proc-${p.pid}-${p.seq}`,
				lane: 'processes',
				label: basename(p.binary),
				title: `${basename(p.binary)} (PID ${p.pid})`,
				summary: cmdStr.length > 140 ? `${cmdStr.slice(0, 137)}…` : cmdStr,
				meta: [`PID ${p.pid}`, `PPID ${p.ppid}`, p.cwd || '/home/max', formatSec(off)],
				offsetMs: off,
				seqOrder: p.seq,
				naturalSpanMs: spanMs,
				tone: isShim ? 'rose' : isSuspicious ? 'amber' : 'blue',
				correlate: isShim,
				targetCard: 'processes'
			});
		});

		// 2. Network
		const netLimit = expanded ? 120 : 40;
		const netSorted = [...run.networkRequests].sort((a, b) => a.seq - b.seq).slice(0, netLimit);
		netSorted.forEach((req, idx) => {
			const off = toOffset(req.ts, idx, netSorted.length);
			const hasLeak = req.canary_leaked && req.canary_leaked.length > 0;
			events.push({
				id: `net-${req.seq}-${req.host}`,
				lane: 'network',
				label: req.blocked ? `Blocked ${req.host}` : req.host,
				title: `${req.method} ${req.host}`,
				summary: hasLeak
					? `Canary token (${req.canary_leaked.join(', ')}) observed in outbound payload to ${req.host}${req.path}.`
					: req.blocked
						? `Blocked outbound request to ${req.ip}:${req.port}${req.path} by egress SSRF policy.`
						: `${req.proto.toUpperCase()} ${req.status} · ${req.path}`,
				meta: [`${req.ip}:${req.port}`, `HTTP ${req.status}`, `PID ${req.pid}`, formatSec(off)],
				offsetMs: off,
				seqOrder: req.seq,
				naturalSpanMs: Math.max(40, req.queued_ms || 40),
				tone: hasLeak ? 'rose' : 'amber',
				correlate: hasLeak || req.blocked,
				targetCard: 'network'
			});
		});

		// 3. Files & Canaries (prioritize canary/sensitive accesses)
		const sensitiveFiles = run.fileAccesses.filter((f) => f.sensitive || Boolean(f.canary_id));
		const fileLimit = expanded ? 120 : 36;
		const filePool = (sensitiveFiles.length > 0 ? sensitiveFiles : run.fileAccesses).slice(0, fileLimit);
		filePool.forEach((f, idx) => {
			const off = toOffset(f.ts, idx, filePool.length);
			events.push({
				id: `file-${f.seq}-${f.path}`,
				lane: 'files',
				label: f.canary_id ? f.canary_id.replace('canary_', '') : basename(f.path),
				title: `${f.op} ${basename(f.path)}`,
				summary: f.canary_id
					? `Honeypot canary ${f.canary_id} accessed at ${f.path}.`
					: `Process PID ${f.pid} performed ${f.op} on ${f.path}.`,
				meta: [
					`PID ${f.pid}`,
					f.op,
					f.canary_id ? f.canary_id : f.sensitive ? 'Sensitive' : 'Standard',
					formatSec(off)
				],
				offsetMs: off,
				seqOrder: f.seq,
				naturalSpanMs: 0,
				tone: 'violet',
				correlate: Boolean(f.canary_id),
				targetCard: 'syscalls'
			});
		});

		// 4. Detections
		const alertLimit = expanded ? 80 : 30;
		const alerts = run.alerts.slice(0, alertLimit);
		if (alerts.length > 0) {
			alerts.forEach((a, idx) => {
				const off = toOffset(a.ts, idx, alerts.length);
				events.push({
					id: `al-${a.id}-${a.seq}`,
					lane: 'detections',
					label: a.category.replace(/_/g, ' '),
					title: a.title,
					summary: a.detail,
					meta: [a.severity, a.category, formatSec(off)],
					offsetMs: off,
					seqOrder: a.seq,
					naturalSpanMs: 0,
					tone: a.severity === 'critical' || a.severity === 'high' ? 'rose' : 'amber',
					correlate: true,
					targetCard: 'detections'
				});
			});
		} else if (!isRunning && run.analysis?.verdict === 'CLEAN') {
			events.push({
				id: 'clean-verdict',
				lane: 'detections',
				label: 'Verified clean',
				title: 'No threats detected',
				summary: run.analysis.summary,
				meta: ['Clean', `${run.analysis.score}/100 risk`, formatSec(totalMs)],
				offsetMs: totalMs * 0.86,
				seqOrder: Number.MAX_SAFE_INTEGER,
				naturalSpanMs: totalMs * 0.1,
				tone: 'emerald',
				correlate: false,
				targetCard: 'detections'
			});
		}

		// Detect burstiness: >= 4 events and > 65% occur inside a 10% slice of totalMs
		let isBursty = false;
		if (events.length >= 4 && totalMs > 200) {
			const sortedOff = events.map((e) => e.offsetMs).sort((a, b) => a - b);
			const windowMs = totalMs * 0.1;
			let left = 0;
			let maxInWindow = 0;
			for (let right = 0; right < sortedOff.length; right++) {
				while (sortedOff[right] - sortedOff[left] > windowMs) left += 1;
				maxInWindow = Math.max(maxInWindow, right - left + 1);
			}
			isBursty = maxInWindow / events.length > 0.65;
		}

		return {
			totalMs,
			events,
			isBursty,
			hiddenWrappers: run.processes.length - procs.length
		};
	});

	// Pack events into collision-free sub-rows (or sequential steps)
	const packedLayout = $derived.by(() => {
		const { totalMs, events } = rawTimeline;
		const activeZoom = scaleMode === 'time' ? zoom : 1;
		const maxSubRows = expanded ? 120 : 3;
		const usableSpan = 96.5; // Leave room for right-edge playhead
		const gapPct = scaleMode === 'sequence' ? 0.6 : 0.9 / activeZoom;

		// Global chronological sequence order for Sequence mode
		const chronological = [...events].sort((a, b) => {
			if (a.offsetMs !== b.offsetMs) return a.offsetMs - b.offsetMs;
			return a.seqOrder - b.seqOrder;
		});
		const seqIndexMap = new Map<string, number>();
		chronological.forEach((ev, i) => seqIndexMap.set(ev.id, i));
		const seqCount = Math.max(1, chronological.length);

		const lanePills: Record<LaneKey, PlacedPill[]> = {
			processes: [],
			network: [],
			files: [],
			detections: []
		};
		const laneRowCounts: Record<LaneKey, number> = {
			processes: 0,
			network: 0,
			files: 0,
			detections: 0
		};

		const laneKeys: LaneKey[] = ['processes', 'network', 'files', 'detections'];

		for (const lane of laneKeys) {
			const laneEvs = chronological.filter((e) => e.lane === lane);
			if (laneEvs.length === 0) continue;

			if (scaleMode === 'sequence') {
				const slotPct = usableSpan / seqCount;
				const subRowEnds: number[] = [];
				const placed: PlacedPill[] = [];

				for (const ev of laneEvs) {
					const idx = seqIndexMap.get(ev.id) ?? 0;
					const minLabelPct = Math.max(7.2, Math.min(17, ev.label.length * 0.68 + 3.2));
					const widthPct = Math.max(minLabelPct, Math.min(20, slotPct * 0.9));
					const leftPct = Math.min(usableSpan - widthPct, Math.max(0, idx * slotPct));

					let chosenRow = -1;
					for (let r = 0; r < subRowEnds.length; r++) {
						if (subRowEnds[r] + gapPct <= leftPct) {
							chosenRow = r;
							break;
						}
					}

					if (chosenRow !== -1) {
						subRowEnds[chosenRow] = leftPct + widthPct;
						placed.push({
							id: ev.id,
							lane,
							subRow: chosenRow,
							leftPct,
							widthPct,
							label: ev.label,
							tone: ev.tone,
							correlate: ev.correlate,
							events: [ev],
							isCluster: false
						});
					} else if (subRowEnds.length < maxSubRows) {
						const r = subRowEnds.length;
						subRowEnds.push(leftPct + widthPct);
						placed.push({
							id: ev.id,
							lane,
							subRow: r,
							leftPct,
							widthPct,
							label: ev.label,
							tone: ev.tone,
							correlate: ev.correlate,
							events: [ev],
							isCluster: false
						});
					} else {
						// Merge into burst cluster on the last visible row
						const lastRow = maxSubRows - 1;
						const prevOnLast = [...placed].reverse().find((p) => p.subRow === lastRow);
						if (prevOnLast) {
							prevOnLast.events = [...prevOnLast.events, ev];
							prevOnLast.isCluster = true;
							prevOnLast.label = `${prevOnLast.events.length} ${laneUnit(lane)}`;
							prevOnLast.tone = highestTone(prevOnLast.events);
							prevOnLast.correlate = prevOnLast.correlate || ev.correlate;
							const newEnd = Math.min(
								usableSpan,
								Math.max(prevOnLast.leftPct + prevOnLast.widthPct, leftPct + widthPct)
							);
							prevOnLast.widthPct = Math.max(prevOnLast.widthPct, newEnd - prevOnLast.leftPct);
							subRowEnds[lastRow] = prevOnLast.leftPct + prevOnLast.widthPct;
						}
					}
				}

				lanePills[lane] = placed;
				laneRowCounts[lane] = Math.max(1, subRowEnds.length);
			} else {
				// TIME MODE: exact timestamp axis with collision-free sub-row packing & burst clustering
				const subRowEnds: number[] = [];
				const placed: PlacedPill[] = [];

				for (const ev of laneEvs) {
					const minLabelPct = Math.max(6.8, Math.min(18, ev.label.length * 0.68 + 3.2)) / activeZoom;
					const naturalPct = (ev.naturalSpanMs / totalMs) * usableSpan;
					const widthPct = Math.max(minLabelPct, Math.min(24 / activeZoom, naturalPct));
					const rawLeft = (ev.offsetMs / totalMs) * usableSpan;
					const leftPct = Math.min(usableSpan - widthPct, Math.max(0, rawLeft));

					let chosenRow = -1;
					for (let r = 0; r < subRowEnds.length; r++) {
						if (subRowEnds[r] + gapPct <= leftPct) {
							chosenRow = r;
							break;
						}
					}

					if (chosenRow !== -1) {
						subRowEnds[chosenRow] = leftPct + widthPct;
						placed.push({
							id: ev.id,
							lane,
							subRow: chosenRow,
							leftPct,
							widthPct,
							label: ev.label,
							tone: ev.tone,
							correlate: ev.correlate,
							events: [ev],
							isCluster: false
						});
					} else if (subRowEnds.length < maxSubRows) {
						const r = subRowEnds.length;
						subRowEnds.push(leftPct + widthPct);
						placed.push({
							id: ev.id,
							lane,
							subRow: r,
							leftPct,
							widthPct,
							label: ev.label,
							tone: ev.tone,
							correlate: ev.correlate,
							events: [ev],
							isCluster: false
						});
					} else {
						// Overflowing simultaneous burst: merge cleanly into a burst cluster pill
						const lastRow = maxSubRows - 1;
						const prevOnLast = [...placed].reverse().find((p) => p.subRow === lastRow);
						if (prevOnLast) {
							prevOnLast.events = [...prevOnLast.events, ev];
							prevOnLast.isCluster = true;
							prevOnLast.label = `${prevOnLast.events.length} ${laneUnit(lane)}`;
							prevOnLast.tone = highestTone(prevOnLast.events);
							prevOnLast.correlate = prevOnLast.correlate || ev.correlate;
							const clusterMinW = Math.max(9.5 / activeZoom, prevOnLast.widthPct);
							prevOnLast.leftPct = Math.min(prevOnLast.leftPct, Math.max(0, usableSpan - clusterMinW));
							const newEnd = Math.min(
								usableSpan,
								Math.max(prevOnLast.leftPct + clusterMinW, leftPct + widthPct)
							);
							prevOnLast.widthPct = newEnd - prevOnLast.leftPct;
							subRowEnds[lastRow] = prevOnLast.leftPct + prevOnLast.widthPct;
						}
					}
				}

				lanePills[lane] = placed;
				laneRowCounts[lane] = Math.max(1, subRowEnds.length);
			}
		}

		// Build bottom ruler ticks
		const ticks: Array<{ pct: number; label: string; sub?: string }> = [];
		if (scaleMode === 'sequence') {
			const stepCount = Math.min(5, seqCount);
			for (let i = 0; i < stepCount; i++) {
				const idx =
					stepCount === 1
						? 0
						: Math.min(seqCount - 1, Math.round((i / (stepCount - 1)) * (seqCount - 1)));
				const ev = chronological[idx];
				const pct = (idx / Math.max(1, seqCount)) * usableSpan;
				ticks.push({
					pct,
					label: `#${idx + 1}`,
					sub: ev ? (ev.offsetMs === 0 ? '0s' : `+${formatSec(ev.offsetMs)}`) : undefined
				});
			}
		} else {
			const divisions = 4 * activeZoom;
			for (let i = 0; i < divisions; i++) {
				const frac = i / divisions;
				ticks.push({
					pct: frac * usableSpan,
					label: i === 0 ? '0s' : formatSec(totalMs * frac)
				});
			}
		}

		const correlationLines = Object.values(lanePills)
			.flat()
			.filter((p) => p.correlate)
			.slice(0, 8);

		return {
			lanePills,
			laneRowCounts,
			ticks,
			correlationLines,
			activeZoom,
			totalMs
		};
	});

	const ALL_LANES: Array<{ key: LaneKey; label: string; dotClass: string }> = [
		{ key: 'processes', label: 'Processes', dotClass: 'leg-blue' },
		{ key: 'network', label: 'Network', dotClass: 'leg-amber' },
		{ key: 'files', label: 'Files & canaries', dotClass: 'leg-violet' },
		{ key: 'detections', label: 'Detections', dotClass: 'leg-rose' }
	];

	const visibleLanes = $derived(
		expanded ? ALL_LANES.filter((l) => !hiddenLanes[l.key]) : ALL_LANES
	);

	function toggleLane(key: LaneKey): void {
		hiddenLanes = { ...hiddenLanes, [key]: !hiddenLanes[key] };
		pinnedPill = null;
		hoveredPill = null;
	}

	function handleSelectPill(pill: PlacedPill): void {
		if (pinnedPill?.id === pill.id) {
			pinnedPill = null;
		} else {
			pinnedPill = pill;
		}
	}

	function laneHeightPx(key: LaneKey): number {
		const rows = packedLayout.laneRowCounts[key];
		if (rows === 0) return 18;
		return rows * 26 + (rows - 1) * 4 + 8;
	}

	function popoverLeftPct(pill: PlacedPill): number {
		return Math.max(8, Math.min(68, pill.leftPct));
	}
</script>

<svelte:window onkeydowncapture={handleTimelineKeydown} />

<section
	class="obs-card timeline-card"
	class:is-expanded={expanded}
	aria-label="Execution timeline"
	onmouseleave={() => (hoveredPill = null)}
>
	<div class="timeline-top">
		<div class="obs-card-title-group">
			<span class="obs-card-icon" aria-hidden="true">
				<svg width="15" height="15" viewBox="0 0 15 15" fill="none">
					<path
						d="M1.75 7.5H4.25L5.75 3.25L8.25 11.75L10 7.5H13.25"
						stroke="currentColor"
						stroke-width="1.3"
						stroke-linecap="round"
						stroke-linejoin="round"
					/>
				</svg>
			</span>
			<h2 class="obs-card-title">Execution timeline</h2>
			<span class="obs-card-count tabular">{rawTimeline.events.length} events</span>
			{#if rawTimeline.isBursty && scaleMode === 'time'}
				<button
					type="button"
					class="burst-hint-pill"
					onclick={() => setScaleMode('sequence')}
					title="Most events occurred in a tight burst — switch to Sequence waterfall"
				>
					<span class="status-dot info"></span>
					Bursty · view sequence
				</button>
			{/if}
		</div>

		<div class="timeline-controls">
			{#if expanded}
				<div class="lane-filters" role="group" aria-label="Toggle lanes">
					{#each ALL_LANES as lane (lane.key)}
						<button
							type="button"
							class="lane-chip"
							class:is-off={hiddenLanes[lane.key]}
							onclick={() => toggleLane(lane.key)}
						>
							<span class={`leg-pill ${lane.dotClass}`}></span>
							{lane.label}
						</button>
					{/each}
				</div>
			{:else}
				<div class="legend-row">
					<span class="leg-item"><span class="leg-pill leg-blue"></span>Processes</span>
					<span class="leg-item"><span class="leg-pill leg-amber"></span>Network</span>
					<span class="leg-item"><span class="leg-pill leg-violet"></span>Files</span>
					<span class="leg-item"><span class="leg-pill leg-rose"></span>Detections</span>
				</div>
			{/if}

			<!-- Time | Sequence Toggle -->
			<div class="seg-track" role="tablist" aria-label="Timeline scale mode">
				<button
					type="button"
					role="tab"
					aria-selected={scaleMode === 'time'}
					class="seg-thumb sm-thumb"
					class:active={scaleMode === 'time'}
					onclick={() => setScaleMode('time')}
				>
					Time
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={scaleMode === 'sequence'}
					class="seg-thumb sm-thumb"
					class:active={scaleMode === 'sequence'}
					onclick={() => setScaleMode('sequence')}
				>
					Sequence
				</button>
			</div>

			<!-- Horizontal Zoom Controls (Time mode) -->
			{#if scaleMode === 'time'}
				<div class="seg-track" role="group" aria-label="Timeline zoom">
					{#each zoomLevels as z (z)}
						<button
							type="button"
							class="seg-thumb sm-thumb mono"
							class:active={zoom === z}
							onclick={() => setZoom(z)}
						>
							{z}x
						</button>
					{/each}
				</div>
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

	<div class="timeline-stage">
		<div class="timeline-layout">
			<!-- Sticky Left Lane Labels Column -->
			<div class="labels-col">
				{#each visibleLanes as lane (lane.key)}
					{@const rowCount = packedLayout.laneRowCounts[lane.key]}
					{@const pillCount = packedLayout.lanePills[lane.key].reduce(
						(acc, p) => acc + p.events.length,
						0
					)}
					<div
						class="lane-label-cell"
						class:is-empty={rowCount === 0}
						style={`height: ${laneHeightPx(lane.key)}px`}
					>
						<span class="lane-name">{lane.label}</span>
						{#if pillCount > 0}
							<span class="lane-badge mono tabular">{pillCount}</span>
						{/if}
					</div>
				{/each}
				<div class="ruler-label-spacer"></div>
			</div>

			<!-- Horizontally Scrollable Zoomed Track Viewport -->
			<div class="tracks-viewport">
				<div class="tracks-canvas" style={`width: ${packedLayout.activeZoom * 100}%`}>
					<!-- Gridlines, correlation drops, and playhead -->
					<div class="grid-overlay" aria-hidden="true">
						{#each packedLayout.ticks as tick, i (i)}
							<span class="grid-line" style={`left: ${tick.pct}%`}></span>
						{/each}

						{#each packedLayout.correlationLines as pill (pill.id)}
							<span
								class={`corr-line corr-${pill.tone}`}
								style={`left: ${Math.min(96.5, pill.leftPct + pill.widthPct / 2)}%`}
							></span>
						{/each}

						<span class="playhead-line" class:live-playhead={isRunning} style="left: 98%">
							<span class="playhead-dot"></span>
							<span class="playhead-badge mono tabular">
								{isRunning ? 'Live' : formatSec(packedLayout.totalMs)}
							</span>
						</span>
					</div>

					<!-- Swimlane Tracks -->
					<div class="tracks-stack">
						{#each visibleLanes as lane (lane.key)}
							{@const pills = packedLayout.lanePills[lane.key]}
							{@const rowCount = packedLayout.laneRowCounts[lane.key]}
							<div
								class="lane-track"
								class:is-empty={rowCount === 0}
								style={`height: ${laneHeightPx(lane.key)}px`}
							>
								<div class="idle-hatch" aria-hidden="true"></div>
								{#each pills as pill (pill.id)}
									{@const isActive = activePopover?.id === pill.id}
									<button
										type="button"
										class={`ev-pill ev-${pill.tone}`}
										class:is-cluster={pill.isCluster}
										class:is-active={isActive}
										style={`left: ${pill.leftPct}%; width: ${pill.widthPct}%; top: ${4 + pill.subRow * 30}px;`}
										onmouseenter={() => (hoveredPill = pill)}
										onfocus={() => (hoveredPill = pill)}
										onclick={() => handleSelectPill(pill)}
									>
										<span class="ev-text">{pill.label}</span>
									</button>
								{/each}
							</div>
						{/each}
					</div>

					<!-- Bottom Ruler -->
					<div class="ruler-track mono tabular">
						{#each packedLayout.ticks as tick, idx (idx)}
							<span class="ruler-tick" style={`left: ${tick.pct}%`}>
								{tick.label}
								{#if tick.sub}
									<span class="ruler-sub">{tick.sub}</span>
								{/if}
							</span>
						{/each}
					</div>
				</div>
			</div>
		</div>
	</div>

	<!-- Interactive Floating Dark Popover (Direct child of timeline-card so it stays pinned in expanded modal) -->
	{#if activePopover}
			<div
				class="timeline-popover"
				class:is-cluster-pop={activePopover.isCluster}
				style={`left: ${popoverLeftPct(activePopover)}%`}
				role="status"
			>
				{#if activePopover.isCluster}
					<div class="pop-head">
						<span class={`pop-dot pop-${activePopover.tone}`}></span>
						<span class="pop-title">
							Burst cluster ({activePopover.events.length} {laneUnit(activePopover.lane)})
						</span>
						{#if pinnedPill}
							<button
								type="button"
								class="pop-close"
								aria-label="Close popover"
								onclick={() => {
									pinnedPill = null;
									hoveredPill = null;
								}}
							>
								×
							</button>
						{/if}
					</div>
					<ul class="cluster-list">
						{#each activePopover.events.slice(0, 8) as ev (ev.id)}
							<li class="cluster-row">
								<span class={`pop-dot pop-${ev.tone}`}></span>
								<div class="cluster-copy">
									<span class="cluster-title">{ev.title}</span>
									<span class="cluster-sub mono">{ev.summary}</span>
								</div>
								<span class="cluster-time mono tabular">{formatSec(ev.offsetMs)}</span>
								{#if onJumpToCard}
									<button
										type="button"
										class="pop-inspect"
										onclick={() => {
											pinnedPill = null;
											hoveredPill = null;
											onJumpToCard(ev.targetCard);
										}}
									>
										→
									</button>
								{/if}
							</li>
						{/each}
						{#if activePopover.events.length > 8}
							<li class="cluster-more mono">
								+{activePopover.events.length - 8} more — click Expand to inspect full waterfall
							</li>
						{/if}
					</ul>
				{:else}
					{@const ev = activePopover.events[0]}
					<div class="pop-head">
						<span class={`pop-dot pop-${ev.tone}`}></span>
						<span class="pop-title">{ev.title}</span>
						{#if onJumpToCard}
							<button
								type="button"
								class="pop-inspect"
								onclick={() => {
									pinnedPill = null;
									hoveredPill = null;
									onJumpToCard(ev.targetCard);
								}}
							>
								Inspect →
							</button>
						{/if}
						{#if pinnedPill}
							<button
								type="button"
								class="pop-close"
								aria-label="Close popover"
								onclick={() => {
									pinnedPill = null;
									hoveredPill = null;
								}}
							>
								×
							</button>
						{/if}
					</div>
					<p class="pop-summary">{ev.summary}</p>
					<div class="pop-meta mono tabular">
						{#each ev.meta as m, i (i)}
							{#if i > 0}
								<span class="pop-sep">·</span>
							{/if}
							<span>{m}</span>
						{/each}
					</div>
				{/if}
			</div>
	{/if}
</section>

<style>
	.timeline-card {
		position: relative;
		overflow: visible;
	}

	.timeline-card.is-expanded {
		height: 100%;
		border: none;
		border-radius: 0;
		box-shadow: none;
		overflow: hidden;
	}

	.timeline-top {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 14px;
		flex-wrap: wrap;
		padding: 14px 20px 12px;
		border-bottom: 1px solid var(--border-hairline);
		flex-shrink: 0;
	}

	.burst-hint-pill {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		padding: 3px 9px;
		border-radius: var(--radius-pill);
		background: var(--viz-blue-bg);
		border: 1px solid var(--viz-blue-border);
		color: var(--viz-blue);
		font-size: 11.5px;
		font-weight: 500;
		transition: filter 0.12s ease;
	}

	.burst-hint-pill:hover {
		filter: brightness(1.15);
	}

	.timeline-controls {
		display: flex;
		align-items: center;
		gap: 10px;
		flex-wrap: wrap;
	}

	.legend-row {
		display: flex;
		align-items: center;
		gap: 12px;
		flex-wrap: wrap;
		font-size: 12px;
		color: var(--text-secondary);
		margin-right: 4px;
	}

	.leg-item {
		display: inline-flex;
		align-items: center;
		gap: 5px;
	}

	.leg-pill {
		display: inline-block;
		width: 11px;
		height: 7px;
		border-radius: 3px;
	}

	.leg-blue {
		background: var(--viz-blue);
	}

	.leg-amber {
		background: var(--viz-amber);
	}

	.leg-violet {
		background: var(--viz-violet);
	}

	.leg-rose {
		background: var(--viz-rose);
	}

	.lane-filters {
		display: flex;
		align-items: center;
		gap: 6px;
		flex-wrap: wrap;
	}

	.lane-chip {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		padding: 4px 9px;
		border-radius: var(--radius-md);
		background: var(--bg-elevated);
		border: 1px solid var(--border-subtle);
		font-size: 12px;
		color: var(--text-primary);
		transition: opacity 0.12s ease;
	}

	.lane-chip.is-off {
		opacity: 0.4;
		color: var(--text-muted);
	}

	.sm-thumb {
		padding: 3px 9px;
		font-size: 11.5px;
	}

	.timeline-stage {
		position: relative;
		padding: 16px 20px 14px;
		flex: 1;
		min-height: 0;
	}

	.is-expanded .timeline-stage {
		overflow-y: auto;
	}

	.timeline-layout {
		display: grid;
		grid-template-columns: 128px minmax(0, 1fr);
		gap: 12px;
		align-items: start;
	}

	.labels-col {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.lane-label-cell {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 6px;
		font-size: 12px;
		color: var(--text-secondary);
		padding-right: 4px;
	}

	.lane-label-cell.is-empty {
		color: var(--text-muted);
		opacity: 0.55;
		font-size: 11.5px;
	}

	.lane-name {
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.lane-badge {
		font-size: 10.5px;
		color: var(--text-muted);
	}

	.ruler-label-spacer {
		height: 24px;
	}

	.tracks-viewport {
		min-width: 0;
		overflow-x: auto;
		padding-bottom: 4px;
	}

	.tracks-canvas {
		position: relative;
		min-width: 100%;
	}

	.grid-overlay {
		position: absolute;
		top: 0;
		bottom: 24px;
		left: 0;
		right: 0;
		pointer-events: none;
	}

	.grid-line {
		position: absolute;
		top: 0;
		bottom: 0;
		width: 1px;
		background: rgba(255, 255, 255, 0.038);
	}

	.corr-line {
		position: absolute;
		top: 8px;
		bottom: 4px;
		width: 1px;
		border-left: 1px dashed rgba(255, 255, 255, 0.14);
	}

	.corr-rose {
		border-left-color: rgba(244, 63, 94, 0.34);
	}

	.corr-amber {
		border-left-color: rgba(245, 158, 11, 0.3);
	}

	.corr-violet {
		border-left-color: rgba(192, 132, 252, 0.28);
	}

	.playhead-line {
		position: absolute;
		top: -4px;
		bottom: -22px;
		width: 1.5px;
		background: rgba(96, 165, 250, 0.72);
	}

	.playhead-dot {
		position: absolute;
		top: -4px;
		left: -3.25px;
		width: 8px;
		height: 8px;
		border-radius: 50%;
		background: var(--viz-blue);
	}

	.live-playhead .playhead-dot {
		animation: ph-pulse 1.3s ease-in-out infinite;
	}

	@keyframes ph-pulse {
		0%,
		100% {
			opacity: 1;
		}
		50% {
			opacity: 0.35;
		}
	}

	.playhead-badge {
		position: absolute;
		bottom: -2px;
		right: 6px;
		padding: 2px 7px;
		border-radius: 5px;
		background: rgba(59, 130, 246, 0.24);
		border: 1px solid rgba(96, 165, 250, 0.45);
		color: #93c5fd;
		font-size: 11px;
		font-weight: 500;
		white-space: nowrap;
	}

	.tracks-stack {
		display: flex;
		flex-direction: column;
		gap: 8px;
		position: relative;
		z-index: 1;
	}

	.lane-track {
		position: relative;
		border-radius: 7px;
		background: rgba(255, 255, 255, 0.018);
		border: 1px solid rgba(255, 255, 255, 0.045);
		overflow: hidden;
	}

	.lane-track.is-empty {
		opacity: 0.48;
		border-radius: 5px;
	}

	.idle-hatch {
		position: absolute;
		inset: 0;
		opacity: 0.42;
		background: repeating-linear-gradient(
			-45deg,
			rgba(255, 255, 255, 0.03),
			rgba(255, 255, 255, 0.03) 3px,
			transparent 3px,
			transparent 8px
		);
	}

	.ev-pill {
		position: absolute;
		height: 24px;
		border-radius: 6px;
		border: 1px solid transparent;
		padding: 0 8px;
		display: inline-flex;
		align-items: center;
		overflow: hidden;
		text-align: left;
		transition:
			filter 0.12s ease,
			box-shadow 0.12s ease;
	}

	.ev-pill:hover,
	.ev-pill.is-active {
		filter: brightness(1.14);
		z-index: 4;
		box-shadow: 0 0 0 1.5px rgba(255, 255, 255, 0.36);
	}

	.ev-pill.is-cluster {
		border-style: dashed;
		font-weight: 600;
	}

	.ev-text {
		font-size: 11px;
		font-weight: 500;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.ev-blue {
		background: rgba(59, 130, 246, 0.85);
		border-color: rgba(147, 197, 253, 0.4);
		color: #09090b;
	}

	.ev-amber {
		background: rgba(245, 158, 11, 0.86);
		border-color: rgba(253, 230, 138, 0.4);
		color: #09090b;
	}

	.ev-violet {
		background: rgba(168, 85, 247, 0.84);
		border-color: rgba(233, 213, 255, 0.4);
		color: #faf5ff;
	}

	.ev-rose {
		background: rgba(244, 63, 94, 0.26);
		border-color: rgba(244, 63, 94, 0.68);
		color: #fda4af;
	}

	.ev-emerald {
		background: rgba(34, 197, 94, 0.84);
		border-color: rgba(134, 239, 172, 0.4);
		color: #052e16;
	}

	.ruler-track {
		position: relative;
		height: 22px;
		margin-top: 10px;
		font-size: 11px;
		color: var(--text-muted);
	}

	.ruler-tick {
		position: absolute;
		top: 0;
		display: inline-flex;
		align-items: baseline;
		gap: 4px;
		white-space: nowrap;
	}

	.ruler-sub {
		font-size: 10px;
		opacity: 0.72;
	}

	/* Floating Dark Popover Card */
	.timeline-popover {
		position: absolute;
		top: calc(100% - 6px);
		z-index: 25;
		width: 320px;
		max-width: calc(100% - 32px);
		background: var(--bg-popover);
		border-radius: 10px;
		box-shadow: var(--popover-shadow);
		padding: 13px 15px;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.timeline-popover.is-cluster-pop {
		width: 380px;
	}

	.is-expanded .timeline-popover {
		top: auto;
		bottom: 18px;
	}

	.pop-head {
		display: flex;
		align-items: center;
		gap: 8px;
	}

	.pop-dot {
		width: 8px;
		height: 8px;
		border-radius: 50%;
		flex-shrink: 0;
	}

	.pop-blue {
		background: var(--viz-blue);
	}

	.pop-amber {
		background: var(--viz-amber);
	}

	.pop-violet {
		background: var(--viz-violet);
	}

	.pop-rose {
		background: var(--viz-rose);
	}

	.pop-emerald {
		background: var(--viz-emerald);
	}

	.pop-title {
		font-size: 13px;
		font-weight: 600;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		min-width: 0;
	}

	.pop-inspect {
		margin-left: auto;
		background: transparent;
		border: none;
		padding: 0;
		font-size: 11.5px;
		font-weight: 500;
		color: var(--viz-blue);
		flex-shrink: 0;
	}

	.pop-inspect:hover {
		text-decoration: underline;
	}

	.pop-close {
		margin-left: auto;
		background: transparent;
		border: none;
		padding: 0 3px;
		font-size: 15px;
		line-height: 1;
		color: var(--text-muted);
		flex-shrink: 0;
	}

	.pop-inspect + .pop-close {
		margin-left: 4px;
	}

	.pop-close:hover {
		color: var(--text-primary);
	}

	.pop-summary {
		margin: 0;
		font-size: 12px;
		line-height: 1.5;
		color: var(--text-secondary);
		word-break: break-word;
	}

	.pop-meta {
		display: flex;
		align-items: center;
		gap: 6px;
		flex-wrap: wrap;
		font-size: 11px;
		color: var(--text-muted);
	}

	.pop-sep {
		opacity: 0.5;
	}

	.cluster-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 6px;
		max-height: 220px;
		overflow-y: auto;
	}

	.cluster-row {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 6px 8px;
		background: var(--bg-well);
		border: 1px solid var(--border-hairline);
		border-radius: 7px;
	}

	.cluster-copy {
		display: flex;
		flex-direction: column;
		min-width: 0;
		flex: 1;
	}

	.cluster-title {
		font-size: 12px;
		font-weight: 500;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.cluster-sub {
		font-size: 10.5px;
		color: var(--text-muted);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.cluster-time {
		font-size: 10.5px;
		color: var(--text-muted);
		flex-shrink: 0;
	}

	.cluster-more {
		font-size: 11px;
		color: var(--text-muted);
		padding: 2px 4px;
	}

	@media (max-width: 720px) {
		.timeline-layout {
			grid-template-columns: 92px minmax(0, 1fr);
		}
	}
</style>
