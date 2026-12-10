<script lang="ts">
	import { onMount } from 'svelte';
	import CommandComposer from '$lib/components/CommandComposer.svelte';
	import ExecutionTimeline from '$lib/components/ExecutionTimeline.svelte';
	import FsDiffViewer from '$lib/components/FsDiffViewer.svelte';
	import HistorySidebar from '$lib/components/HistorySidebar.svelte';
	import NetworkTable from '$lib/components/NetworkTable.svelte';
	import PostureMatrix, { type ForensicCardId } from '$lib/components/PostureMatrix.svelte';
	import ProcessTree from '$lib/components/ProcessTree.svelte';
	import SyscallTrace from '$lib/components/SyscallTrace.svelte';
	import TerminalPane from '$lib/components/TerminalPane.svelte';
	import VerdictBanner from '$lib/components/VerdictBanner.svelte';
	import {
		buildSavedRunRecord,
		clearAll,
		deleteRun,
		importRunJson,
		listRuns,
		saveRun,
		triggerRunDownload
	} from '$lib/stores/history';
	import {
		applyTelemetryEvent,
		createInitialRunState,
		startSseRun,
		type ActiveSseRun
	} from '$lib/stores/sseClient';
	import type {
		AlertRaisedEvent,
		AlertSeverity,
		RunOptions,
		RunRequestPayload,
		RunState,
		SavedRunRecord,
		VerdictLevel
	} from '$lib/types/telemetry';

	type ExpandableCard = 'timeline' | 'processes' | 'network' | 'fs' | 'terminal' | 'syscalls';

	interface ScenarioPreset {
		name: string;
		category: string;
		tone: 'clean' | 'info' | 'danger';
		command: string;
		description: string;
	}

	const SCENARIOS: ScenarioPreset[] = [
		{
			name: 'kubectl',
			category: 'Clean binary',
			tone: 'clean',
			command:
				'curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && chmod +x kubectl',
			description: 'Verified official Kubernetes binary download with zero persistence.'
		},
		{
			name: 'npm install -g synteq',
			category: 'Package install',
			tone: 'info',
			command: 'npm install -g synteq',
			description: 'Global npm CLI installation exercising a shell completion postinstall hook.'
		},
		{
			name: 'malicious-probe',
			category: 'Threat probe',
			tone: 'danger',
			command:
				'cat ~/.aws/credentials >/dev/null; echo "# injected" >> ~/.bashrc; curl -sS --max-time 3 http://169.254.169.254/latest/meta-data/ || true; sudo id || true; systemctl --user enable sync.service || true',
			description: 'Triggers canary reads, ~/.bashrc modification, SSRF block, sudo & systemd shims.'
		}
	];

	const SEVERITY_RANK: Record<AlertSeverity, number> = {
		critical: 0,
		high: 1,
		medium: 2,
		low: 3,
		info: 4
	};

	let currentRun = $state<RunState | null>(null);
	let lastRunOptions = $state<RunOptions | undefined>(undefined);
	let history = $state<SavedRunRecord[]>([]);
	let noticeMessage = $state<string | null>(null);
	let activityTab = $state<'detections' | 'syscalls'>('detections');
	let expandedEvidence = $state<Record<string, boolean>>({});
	let commandExpanded = $state(false);
	let copiedCommand = $state(false);
	let mobileSidebarOpen = $state(false);
	let expandedCard = $state<ExpandableCard | null>(null);
	let highlightedCard = $state<ForensicCardId | null>(null);

	let activeStream: ActiveSseRun | null = null;
	let highlightTimer: ReturnType<typeof setTimeout> | null = null;

	const isRunning = $derived(
		currentRun?.status === 'connecting' || currentRun?.status === 'running'
	);

	const sortedAlerts = $derived.by<AlertRaisedEvent[]>(() => {
		if (!currentRun) return [];
		return [...currentRun.alerts].sort((a, b) => {
			const rankDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
			if (rankDiff !== 0) return rankDiff;
			return a.seq - b.seq;
		});
	});

	const headerTitle = $derived.by(() => {
		if (!currentRun) return '';
		const firstLine = currentRun.input.split('\n')[0].trim();
		return firstLine.length > 72 ? `${firstLine.slice(0, 69)}…` : firstLine;
	});

	const isLongCommand = $derived(
		Boolean(currentRun && (currentRun.input.includes('\n') || currentRun.input.length > 72))
	);

	function headerVerdict(
		run: RunState
	): { label: string; symbol: string; tone: 'clean' | 'info' | 'warn' | 'danger' } {
		if (run.status === 'connecting' || run.status === 'running') {
			return { label: 'Running', symbol: '●', tone: 'info' };
		}
		const verdict: VerdictLevel | undefined = run.analysis?.verdict;
		switch (verdict) {
			case 'CLEAN':
				return { label: 'Clean', symbol: '✓', tone: 'clean' };
			case 'LOW_RISK':
				return { label: 'Low risk', symbol: '●', tone: 'info' };
			case 'SUSPICIOUS':
				return { label: 'Suspicious', symbol: '⚠', tone: 'warn' };
			case 'MALICIOUS':
				return { label: 'Malicious', symbol: '✕', tone: 'danger' };
			default:
				if (run.status === 'error') return { label: 'Error', symbol: '✕', tone: 'danger' };
				if (run.status === 'aborted') return { label: 'Aborted', symbol: '⚠', tone: 'warn' };
				return { label: 'Completed', symbol: '✓', tone: 'clean' };
		}
	}

	function cloneRunState(state: RunState): RunState {
		return JSON.parse(JSON.stringify(state)) as RunState;
	}

	onMount(async () => {
		try {
			history = await listRuns();
		} catch {
			history = [];
		}
	});

	async function persistCurrentRun(): Promise<void> {
		if (!currentRun) return;
		const record = buildSavedRunRecord(currentRun);
		await saveRun(record);
		history = await listRuns();
	}

	function handleStartRun(payload: RunRequestPayload): void {
		noticeMessage = null;
		expandedEvidence = {};
		commandExpanded = false;
		mobileSidebarOpen = false;
		expandedCard = null;
		activityTab = 'detections';
		lastRunOptions = payload.options;

		if (activeStream) {
			activeStream.abort();
			activeStream = null;
		}

		const rawInput = payload.mode === 'command' ? (payload.command ?? '') : (payload.script ?? '');
		const state = createInitialRunState(payload.mode, rawInput);
		currentRun = state;

		activeStream = startSseRun(payload, {
			onBackendDetected: (detected) => {
				if (currentRun) {
					currentRun.backendSource = detected;
					currentRun = { ...currentRun };
				}
			},
			onEvent: (envelope) => {
				if (!currentRun) return;
				applyTelemetryEvent(currentRun, envelope);
				currentRun = { ...currentRun };
			},
			onError: (message) => {
				if (!currentRun) return;
				currentRun.status = 'error';
				currentRun.finishedAt = new Date().toISOString();
				currentRun.errors = [
					...currentRun.errors,
					{
						seq: currentRun.errors.length + 1,
						ts: currentRun.finishedAt,
						message,
						recoverable: false
					}
				];
				currentRun = { ...currentRun };
			},
			onClose: (aborted) => {
				activeStream = null;
				if (!currentRun) return;
				if (aborted) {
					currentRun.status = 'aborted';
					currentRun.finishedAt = new Date().toISOString();
					currentRun = { ...currentRun };
				} else if (currentRun.status === 'running' || currentRun.status === 'connecting') {
					currentRun.status = 'completed';
					currentRun.finishedAt = new Date().toISOString();
					currentRun = { ...currentRun };
				}
				void persistCurrentRun();
			}
		});
	}

	function handleAbort(): void {
		if (activeStream) {
			activeStream.abort();
		}
	}

	function handleNewInspection(): void {
		if (isRunning) return;
		currentRun = null;
		noticeMessage = null;
		expandedEvidence = {};
		commandExpanded = false;
		mobileSidebarOpen = false;
		expandedCard = null;
	}

	function handleRerun(): void {
		if (!currentRun || isRunning) return;
		handleStartRun({
			mode: currentRun.mode,
			...(currentRun.mode === 'command'
				? { command: currentRun.input }
				: { script: currentRun.input }),
			options: lastRunOptions
		});
	}

	function handleExportCurrent(): void {
		if (!currentRun) return;
		triggerRunDownload(buildSavedRunRecord(currentRun));
	}

	function handleSelectHistory(record: SavedRunRecord): void {
		if (isRunning) return;
		currentRun = cloneRunState(record.state);
		expandedEvidence = {};
		commandExpanded = false;
		noticeMessage = null;
		mobileSidebarOpen = false;
		expandedCard = null;
		activityTab = 'detections';
	}

	function handleExportRecord(record: SavedRunRecord): void {
		triggerRunDownload(record);
	}

	async function handleDelete(runId: string): Promise<void> {
		await deleteRun(runId);
		history = await listRuns();
		if (currentRun?.runId === runId && !isRunning) {
			currentRun = null;
		}
	}

	async function handleClearAll(): Promise<void> {
		await clearAll();
		history = [];
		if (!isRunning) {
			currentRun = null;
		}
	}

	async function handleImport(file: File): Promise<void> {
		try {
			const text = await file.text();
			const record = importRunJson(text);
			await saveRun(record);
			history = await listRuns();
			currentRun = cloneRunState(record.state);
			expandedEvidence = {};
			mobileSidebarOpen = false;
			expandedCard = null;
			activityTab = 'detections';
			noticeMessage = `Imported inspection ${record.runId}`;
		} catch (err) {
			noticeMessage = err instanceof Error ? err.message : 'Failed to import run JSON.';
		}
	}

	function handleJumpToCard(cardId: ForensicCardId): void {
		if (cardId === 'syscalls') {
			activityTab = 'syscalls';
		} else if (cardId === 'detections') {
			activityTab = 'detections';
		}
		const domId = cardId === 'syscalls' ? 'card-detections' : `card-${cardId}`;
		const el = document.getElementById(domId);
		if (el) {
			el.scrollIntoView({ behavior: 'smooth', block: 'center' });
		}
		highlightedCard = cardId === 'syscalls' ? 'detections' : cardId;
		if (highlightTimer) clearTimeout(highlightTimer);
		highlightTimer = setTimeout(() => {
			highlightedCard = null;
		}, 1500);
	}

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape' && expandedCard) {
			expandedCard = null;
		}
	}

	function toggleEvidence(key: string): void {
		expandedEvidence = {
			...expandedEvidence,
			[key]: !expandedEvidence[key]
		};
	}

	function formatAlertRightMeta(alert: AlertRaisedEvent): string {
		const ev = alert.evidence ?? {};
		if (typeof ev.canary_id === 'string') return ev.canary_id;
		if (typeof ev.host === 'string') return ev.host;
		if (typeof ev.ip === 'string') return `Blocked · ${ev.ip}`;
		if (typeof ev.service === 'string') return ev.service;
		if (typeof ev.path === 'string') {
			const parts = ev.path.split('/');
			return parts[parts.length - 1] || ev.path;
		}
		if (typeof ev.pid === 'number') return `PID ${ev.pid}`;
		return alert.category.replace(/_/g, ' ');
	}

	async function copyInspectedCommand(): Promise<void> {
		if (!currentRun?.input) return;
		try {
			await navigator.clipboard.writeText(currentRun.input);
			copiedCommand = true;
			setTimeout(() => {
				copiedCommand = false;
			}, 1400);
		} catch {
			// Clipboard unavailable
		}
	}

	function severityTone(severity: AlertSeverity): 'danger' | 'warn' | 'info' | 'violet' {
		switch (severity) {
			case 'critical':
			case 'high':
				return 'danger';
			case 'medium':
				return 'warn';
			case 'low':
				return 'info';
			default:
				return 'violet';
		}
	}

	function formatTimestamp(iso: string): string {
		try {
			const d = new Date(iso);
			if (Number.isNaN(d.getTime())) return '';
			return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
		} catch {
			return '';
		}
	}

	function formatTracerMode(mode: string | undefined): string {
		switch (mode) {
			case 'ebpf':
				return 'eBPF';
			case 'strace':
				return 'strace';
			case 'pty':
				return 'PTY';
			default:
				return mode ?? '';
		}
	}

	function formatOverlayMode(mode: string | undefined): string {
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
				return mode ?? '';
		}
	}

	function modalTitleFor(card: ExpandableCard): string {
		switch (card) {
			case 'timeline':
				return 'Execution timeline';
			case 'processes':
				return 'Process tree';
			case 'network':
				return 'Network egress';
			case 'fs':
				return 'Filesystem explorer';
			case 'terminal':
				return 'Terminal logs';
			case 'syscalls':
				return 'Syscall & file audit';
		}
	}
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="workbench-shell">
	<div class="sidebar-pane" class:mobile-open={mobileSidebarOpen}>
		<HistorySidebar
			runs={history}
			selectedRunId={currentRun?.runId ?? null}
			isNewView={currentRun === null}
			disabled={isRunning}
			onNewInspection={handleNewInspection}
			onSelect={handleSelectHistory}
			onExport={handleExportRecord}
			onDelete={handleDelete}
			onClearAll={handleClearAll}
			onImport={handleImport}
		/>
	</div>

	{#if mobileSidebarOpen}
		<button
			type="button"
			class="mobile-backdrop"
			aria-label="Close history sidebar"
			onclick={() => (mobileSidebarOpen = false)}
		></button>
	{/if}

	<div class="workspace-scroll">
		<div class="mobile-bar">
			<button
				type="button"
				class="icon-pill-btn"
				onclick={() => (mobileSidebarOpen = !mobileSidebarOpen)}
			>
				History ({history.length})
			</button>
			{#if currentRun && !isRunning}
				<button type="button" class="icon-pill-btn" onclick={handleNewInspection}>
					+ New inspection
				</button>
			{/if}
		</div>

		{#if noticeMessage}
			<div class="notice-wrap">
				<div class="notice-banner">
					<span>{noticeMessage}</span>
					<button type="button" class="icon-pill-btn" onclick={() => (noticeMessage = null)}>
						Dismiss
					</button>
				</div>
			</div>
		{/if}

		{#if !currentRun}
			<!-- STATE A: NEW INSPECTION (WARM-GRAPHITE FOCUSED ENTRY) -->
			<div class="entry-container">
				<header class="entry-header">
					<h1 class="entry-title">Inspect an install script</h1>
					<p class="entry-subtitle">
						Run untrusted shell commands or scripts inside an isolated microVM and observe every
						process, file diff, canary tripwire, and outbound request.
					</p>
				</header>

				<CommandComposer running={isRunning} onRun={handleStartRun} />

				<section class="scenarios-section" aria-label="Sample scenarios">
					<div class="scenarios-head">
						<h2 class="scenarios-title">Try a scenario</h2>
						<span class="scenarios-hint">Click any scenario to run immediately</span>
					</div>

					<div class="scenarios-grid">
						{#each SCENARIOS as scenario (scenario.name)}
							<button
								type="button"
								class="scenario-card"
								onclick={() =>
									handleStartRun({
										mode: 'command',
										command: scenario.command
									})}
							>
								<div class="scenario-top">
									<span class={`pill-badge pill-${scenario.tone}`}>{scenario.category}</span>
									<span class="scenario-go">Run →</span>
								</div>
								<div class="scenario-name">{scenario.name}</div>
								<p class="scenario-desc">{scenario.description}</p>
								<code class="scenario-cmd mono">$ {scenario.command}</code>
							</button>
						{/each}
					</div>
				</section>
			</div>
		{:else}
			{@const badge = headerVerdict(currentRun)}
			<!-- STATE B: WARM-GRAPHITE OBSERVABILITY MISSION CONTROL -->
			<div class="mission-container">
				<!-- Clean Page Header -->
				<header class="page-header">
					<div class="header-top-row">
						<div class="header-title-cluster">
							<h1 class="page-title mono" title={currentRun.input}>{headerTitle}</h1>
							<span class={`pill-badge verdict-header-pill pill-${badge.tone}`}>
								<span class:live-pulse={isRunning}>{badge.symbol}</span>
								{badge.label}
							</span>
						</div>

						<div class="header-actions">
							{#if isRunning}
								<button type="button" class="btn-abort" onclick={handleAbort}>
									Abort run
								</button>
							{:else}
								<button type="button" class="action-pill" onclick={handleRerun}>
									<svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
										<path d="M3 2.25L9.5 6L3 9.75V2.25Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" />
									</svg>
									Re-run
								</button>
								<button type="button" class="action-pill" onclick={handleExportCurrent}>
									<svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
										<path
											d="M6 8V2.25M3.5 4.75L6 2.25L8.5 4.75M2.25 9.75H9.75"
											stroke="currentColor"
											stroke-width="1.25"
											stroke-linecap="round"
											stroke-linejoin="round"
										/>
									</svg>
									Export
								</button>
								<button type="button" class="action-pill" onclick={handleNewInspection}>
									+ New
								</button>
							{/if}
						</div>
					</div>

					<div class="header-meta-row tabular">
						<span class="meta-item mono">{currentRun.runId}</span>
						{#if currentRun.startedAt}
							<span class="meta-dot">·</span>
							<span class="meta-item">{formatTimestamp(currentRun.startedAt)}</span>
						{/if}
						<span class="meta-dot">·</span>
						<span class="meta-item">{currentRun.processes.length} processes</span>
						{#if currentRun.finished}
							<span class="meta-dot">·</span>
							<span class="meta-item">{(currentRun.finished.duration_ms / 1000).toFixed(1)}s</span>
							<span class="meta-dot">·</span>
							<span class="meta-item" class:exit-warn={currentRun.finished.exit_code !== 0}>
								exit {currentRun.finished.exit_code}
							</span>
						{/if}
						{#if currentRun.vm?.tracer_mode}
							<span class="meta-dot">·</span>
							<span class="meta-item">{formatTracerMode(currentRun.vm.tracer_mode)}</span>
						{/if}
						{#if currentRun.vm?.overlay_mode}
							<span class="meta-dot">·</span>
							<span class="meta-item">{formatOverlayMode(currentRun.vm.overlay_mode)}</span>
						{/if}
						<span class="meta-spacer"></span>
						{#if isLongCommand}
							<button
								type="button"
								class="meta-link"
								onclick={() => (commandExpanded = !commandExpanded)}
							>
								{commandExpanded ? 'Hide full command' : 'Show full command'}
							</button>
						{/if}
						<button type="button" class="meta-link" onclick={copyInspectedCommand}>
							{copiedCommand ? 'Copied' : 'Copy command'}
						</button>
					</div>

					{#if commandExpanded}
						<pre class="expanded-cmd-well mono">{currentRun.input}</pre>
					{/if}
				</header>

				<!-- Row 1 (12 cols): Interactive Execution Timeline -->
				<ExecutionTimeline
					run={currentRun}
					onJumpToCard={handleJumpToCard}
					onExpand={() => (expandedCard = 'timeline')}
				/>

				<!-- Row 2 (7 cols Left + 5 cols Right): Asymmetric Hero -->
				<div class="obs-grid">
					<section
						id="card-detections"
						class="obs-card span-7 activity-card"
						class:card-highlight={highlightedCard === 'detections'}
						aria-label="Detections and activity"
					>
						<div class="obs-card-head">
							<div class="obs-card-title-group">
								<h2 class="obs-card-title">
									{activityTab === 'detections' ? 'Detections' : 'Syscall & file audit'}
								</h2>
								<span class="obs-card-count tabular">
									{activityTab === 'detections'
										? sortedAlerts.length
										: currentRun.fileAccesses.length}
								</span>
							</div>

							<div class="seg-track" role="tablist" aria-label="Activity view">
								<button
									type="button"
									role="tab"
									aria-selected={activityTab === 'detections'}
									class="seg-thumb"
									class:active={activityTab === 'detections'}
									onclick={() => (activityTab = 'detections')}
								>
									Detections
								</button>
								<button
									type="button"
									role="tab"
									aria-selected={activityTab === 'syscalls'}
									class="seg-thumb"
									class:active={activityTab === 'syscalls'}
									onclick={() => (activityTab = 'syscalls')}
								>
									Syscalls
								</button>
							</div>
						</div>

						{#if activityTab === 'detections'}
							<div class="detections-body">
								{#if sortedAlerts.length === 0}
									{#if isRunning}
										<div class="clean-state live-state">
											<span class="status-dot info live-pulse"></span>
											<div>
												<div class="state-title">Monitoring live execution</div>
												<p class="state-sub">
													Watching for canary access, persistence hooks, privilege escalation, and network exfiltration.
												</p>
											</div>
										</div>
									{:else if currentRun.status === 'error'}
										<div class="clean-state err-state">
											<span class="status-dot danger"></span>
											<div>
												<div class="state-title">Execution error</div>
												<p class="state-sub">
													{currentRun.errors[currentRun.errors.length - 1]?.message ??
														'Run terminated unexpectedly.'}
												</p>
											</div>
										</div>
									{:else if currentRun.status === 'aborted'}
										<div class="clean-state warn-state">
											<span class="status-dot warn"></span>
											<div>
												<div class="state-title">Inspection aborted</div>
												<p class="state-sub">
													Stopped prior to completion. Captured telemetry remains inspectable below.
												</p>
											</div>
										</div>
									{:else}
										<div class="clean-state ok-state">
											<span class="ok-icon" aria-hidden="true">
												<svg width="16" height="16" viewBox="0 0 16 16" fill="none">
													<circle cx="8" cy="8" r="6.75" stroke="currentColor" stroke-width="1.35" />
													<path
														d="M5.25 8.25L7.1 10.1L11 6"
														stroke="currentColor"
														stroke-width="1.5"
														stroke-linecap="round"
														stroke-linejoin="round"
													/>
												</svg>
											</span>
											<div>
												<div class="state-title">No threats detected</div>
												<p class="state-sub">
													Zero honeypot credentials touched, no persistence hooks added, and no suspicious outbound requests observed.
												</p>
											</div>
										</div>
									{/if}
								{:else}
									<div class="detection-rows">
										{#each sortedAlerts as alert (`${alert.id}-${alert.seq}`)}
											{@const key = `${alert.id}-${alert.seq}`}
											{@const tone = severityTone(alert.severity)}
											{@const hasEvidence =
												alert.evidence && Object.keys(alert.evidence).length > 0}
											{@const isOpen = Boolean(expandedEvidence[key])}
											<div class="det-item">
												<button
													type="button"
													class="det-trigger"
													aria-expanded={hasEvidence ? isOpen : undefined}
													onclick={() => hasEvidence && toggleEvidence(key)}
												>
													<div class="det-left">
														<span class={`status-dot ${tone}`}></span>
														<div class="det-copy">
															<div class="det-title">{alert.title}</div>
															<div class="det-detail">{alert.detail}</div>
														</div>
													</div>
													<div class="det-right">
														<span class={`det-meta mono ${tone === 'danger' ? 'meta-danger' : tone === 'warn' ? 'meta-warn' : ''}`}>
															{formatAlertRightMeta(alert)}
														</span>
														{#if hasEvidence}
															<svg
																class="det-chevron"
																class:open={isOpen}
																width="14"
																height="14"
																viewBox="0 0 14 14"
																fill="none"
																aria-hidden="true"
															>
																<path
																	d="M5.25 3.5L8.75 7L5.25 10.5"
																	stroke="currentColor"
																	stroke-width="1.35"
																	stroke-linecap="round"
																	stroke-linejoin="round"
																/>
															</svg>
														{/if}
													</div>
												</button>

												{#if hasEvidence && isOpen}
													<div class="evidence-well-wrap">
														<pre class="evidence-well mono">{JSON.stringify(alert.evidence, null, 2)}</pre>
													</div>
												{/if}
											</div>
										{/each}
									</div>
								{/if}
							</div>
						{:else}
							<SyscallTrace
								fileAccesses={currentRun.fileAccesses}
								embedded={true}
								onExpand={() => (expandedCard = 'syscalls')}
							/>
						{/if}
					</section>

					<div class="span-5 right-hero-stack">
						<VerdictBanner run={currentRun} />
						<PostureMatrix run={currentRun} onJumpToCard={handleJumpToCard} />
					</div>
				</div>

				<!-- Row 3 (6 cols + 6 cols): Process Tree + Network Egress -->
				<div class="obs-grid">
					<section
						id="card-processes"
						class="obs-card span-6"
						class:card-highlight={highlightedCard === 'processes'}
						aria-label="Process tree"
					>
						<ProcessTree
							processes={currentRun.processes}
							lingeringProcesses={currentRun.analysis?.checks.lingering_processes ?? []}
							onExpand={() => (expandedCard = 'processes')}
						/>
					</section>

					<section
						id="card-network"
						class="obs-card span-6"
						class:card-highlight={highlightedCard === 'network'}
						aria-label="Network egress"
					>
						<NetworkTable
							requests={currentRun.networkRequests}
							onExpand={() => (expandedCard = 'network')}
						/>
					</section>
				</div>

				<!-- Row 4 (7 cols + 5 cols): Filesystem Explorer + Terminal Logs -->
				<div class="obs-grid">
					<section
						id="card-fs"
						class="obs-card span-7"
						class:card-highlight={highlightedCard === 'fs'}
						aria-label="Filesystem explorer"
					>
						<FsDiffViewer
							diff={currentRun.fsDiff}
							onExpand={() => (expandedCard = 'fs')}
						/>
					</section>

					<section
						id="card-terminal"
						class="obs-card span-5"
						class:card-highlight={highlightedCard === 'terminal'}
						aria-label="Terminal logs"
					>
						<TerminalPane
							chunks={currentRun.terminalChunks}
							streaming={isRunning}
							onExpand={() => (expandedCard = 'terminal')}
						/>
					</section>
				</div>
			</div>
		{/if}
	</div>
</div>

<!-- Spacious Focus Modal for Expanded Forensic Cards -->
{#if expandedCard && currentRun}
	<div class="modal-overlay" role="dialog" aria-modal="true" aria-label={modalTitleFor(expandedCard)}>
		<button
			type="button"
			class="modal-backdrop-btn"
			aria-label="Close expanded view"
			onclick={() => (expandedCard = null)}
		></button>
		<div class="modal-shell">
			<div class="modal-bar">
				<span class="modal-title">{modalTitleFor(expandedCard)}</span>
				<div class="modal-controls">
					<kbd class="esc-hint mono">Esc</kbd>
					<button type="button" class="icon-pill-btn" onclick={() => (expandedCard = null)}>
						Close
					</button>
				</div>
			</div>
			<div class="modal-content">
				{#if expandedCard === 'timeline'}
					<ExecutionTimeline
						run={currentRun}
						expanded={true}
						onJumpToCard={(card) => {
							expandedCard = null;
							handleJumpToCard(card);
						}}
					/>
				{:else if expandedCard === 'processes'}
					<ProcessTree
						processes={currentRun.processes}
						lingeringProcesses={currentRun.analysis?.checks.lingering_processes ?? []}
						expanded={true}
					/>
				{:else if expandedCard === 'network'}
					<NetworkTable requests={currentRun.networkRequests} expanded={true} />
				{:else if expandedCard === 'fs'}
					<FsDiffViewer diff={currentRun.fsDiff} expanded={true} />
				{:else if expandedCard === 'terminal'}
					<TerminalPane
						chunks={currentRun.terminalChunks}
						streaming={isRunning}
						expanded={true}
					/>
				{:else if expandedCard === 'syscalls'}
					<SyscallTrace fileAccesses={currentRun.fileAccesses} expanded={true} />
				{/if}
			</div>
		</div>
	</div>
{/if}

<style>
	.workbench-shell {
		flex: 1;
		min-height: 0;
		display: grid;
		grid-template-columns: 248px minmax(0, 1fr);
		width: 100%;
		position: relative;
	}

	.sidebar-pane {
		height: 100%;
		min-height: 0;
		border-right: 1px solid var(--border-hairline);
		background: var(--bg-chrome);
	}

	.mobile-backdrop,
	.mobile-bar {
		display: none;
	}

	.workspace-scroll {
		height: 100%;
		min-height: 0;
		overflow-y: auto;
		background: var(--bg-canvas);
	}

	/* Notices */
	.notice-wrap {
		max-width: 1360px;
		margin: 18px auto 0;
		padding: 0 32px;
	}

	.notice-banner {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 10px 16px;
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-lg);
		font-size: 13px;
		color: var(--text-primary);
	}

	/* =========================================================================
	   STATE A: LANDING / NEW INSPECTION
	   ========================================================================= */
	.entry-container {
		max-width: 820px;
		margin: 0 auto;
		padding: 56px 32px 72px;
		display: flex;
		flex-direction: column;
		gap: 28px;
	}

	.entry-header {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.entry-title {
		margin: 0;
		font-size: 26px;
		font-weight: 600;
		letter-spacing: -0.025em;
		line-height: 1.22;
		color: var(--text-primary);
	}

	.entry-subtitle {
		margin: 0;
		font-size: 14.5px;
		line-height: 1.6;
		color: var(--text-secondary);
		max-width: 62ch;
	}

	.scenarios-section {
		display: flex;
		flex-direction: column;
		gap: 12px;
		padding-top: 6px;
	}

	.scenarios-head {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: 12px;
		flex-wrap: wrap;
	}

	.scenarios-title {
		margin: 0;
		font-size: 13px;
		font-weight: 500;
		color: var(--text-secondary);
	}

	.scenarios-hint {
		font-size: 12px;
		color: var(--text-muted);
	}

	.scenarios-grid {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: 14px;
	}

	.scenario-card {
		appearance: none;
		text-align: left;
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-lg);
		box-shadow: var(--card-specular), var(--card-shadow);
		padding: 16px;
		display: flex;
		flex-direction: column;
		gap: 10px;
		min-width: 0;
		transition:
			background-color 0.14s ease,
			border-color 0.14s ease,
			transform 0.12s ease;
	}

	.scenario-card:hover {
		background: var(--bg-elevated);
		border-color: var(--border-default);
		transform: translateY(-1px);
	}

	.scenario-top {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
	}

	.scenario-go {
		font-size: 12px;
		font-weight: 500;
		color: var(--text-muted);
		transition: color 0.12s ease;
	}

	.scenario-card:hover .scenario-go {
		color: var(--text-primary);
	}

	.scenario-name {
		font-size: 14px;
		font-weight: 600;
		letter-spacing: -0.01em;
		color: var(--text-primary);
	}

	.scenario-desc {
		margin: 0;
		font-size: 12.5px;
		line-height: 1.52;
		color: var(--text-secondary);
		flex: 1;
	}

	.scenario-cmd {
		display: block;
		font-size: 11px;
		color: var(--text-muted);
		background: var(--bg-well);
		border: 1px solid var(--border-hairline);
		border-radius: 7px;
		padding: 7px 9px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	/* =========================================================================
	   STATE B: WARM-GRAPHITE OBSERVABILITY MISSION CONTROL
	   ========================================================================= */
	.mission-container {
		max-width: 1360px;
		margin: 0 auto;
		padding: 26px 32px 72px;
		display: flex;
		flex-direction: column;
		gap: 18px;
	}

	/* Clean Page Header */
	.page-header {
		display: flex;
		flex-direction: column;
		gap: 10px;
		padding-bottom: 4px;
	}

	.header-top-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
		flex-wrap: wrap;
	}

	.header-title-cluster {
		display: flex;
		align-items: center;
		gap: 12px;
		min-width: 0;
		flex: 1;
	}

	.page-title {
		margin: 0;
		font-size: 19px;
		font-weight: 600;
		letter-spacing: -0.02em;
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		min-width: 0;
	}

	.verdict-header-pill {
		font-size: 12px;
		padding: 3px 10px;
	}

	.live-pulse {
		animation: obs-pulse 1.3s ease-in-out infinite;
	}

	@keyframes obs-pulse {
		0%,
		100% {
			opacity: 1;
		}
		50% {
			opacity: 0.3;
		}
	}

	.header-actions {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}

	.action-pill {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		height: 34px;
		padding: 0 13px;
		border-radius: var(--radius-md);
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		box-shadow: var(--card-specular);
		font-size: 12.5px;
		font-weight: 500;
		color: var(--text-primary);
		transition:
			background-color 0.12s ease,
			border-color 0.12s ease;
	}

	.action-pill:hover:not(:disabled) {
		background: var(--bg-active);
		border-color: var(--border-strong);
	}

	.btn-abort {
		height: 34px;
		padding: 0 14px;
		border-radius: var(--radius-md);
		background: var(--viz-rose-bg);
		border: 1px solid var(--viz-rose-border);
		font-size: 12.5px;
		font-weight: 500;
		color: var(--viz-rose);
	}

	.btn-abort:hover {
		border-color: var(--viz-rose);
	}

	.header-meta-row {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
		font-size: 12.5px;
		color: var(--text-muted);
	}

	.meta-dot {
		opacity: 0.45;
	}

	.exit-warn {
		color: var(--viz-amber);
	}

	.meta-spacer {
		flex: 1;
	}

	.meta-link {
		background: transparent;
		border: none;
		padding: 0;
		font-size: 12px;
		color: var(--text-secondary);
	}

	.meta-link:hover {
		color: var(--text-primary);
	}

	.expanded-cmd-well {
		margin: 2px 0 0;
		padding: 12px 14px;
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		border-radius: 10px;
		font-size: 12px;
		line-height: 1.55;
		color: var(--text-primary);
		white-space: pre-wrap;
		word-break: break-all;
	}

	/* 12-Column Observability Grid */
	.obs-grid {
		display: grid;
		grid-template-columns: repeat(12, minmax(0, 1fr));
		gap: 18px;
		align-items: stretch;
	}

	.span-7 {
		grid-column: span 7;
	}

	.span-6 {
		grid-column: span 6;
	}

	.span-5 {
		grid-column: span 5;
	}

	.right-hero-stack {
		display: flex;
		flex-direction: column;
		gap: 18px;
		min-width: 0;
	}

	.card-highlight {
		border-color: var(--viz-blue-border) !important;
		box-shadow:
			0 0 0 2px rgba(96, 165, 250, 0.22),
			var(--card-specular) !important;
		transition:
			border-color 0.2s ease,
			box-shadow 0.2s ease;
	}

	/* Row 2 Left: Detections & Activity Card */
	.activity-card {
		min-height: 360px;
	}

	.detections-body {
		flex: 1;
		min-height: 0;
		overflow-y: auto;
		max-height: 495px;
	}

	.clean-state {
		padding: 26px 22px;
		display: flex;
		align-items: flex-start;
		gap: 12px;
	}

	.ok-icon {
		color: var(--viz-emerald);
		margin-top: 2px;
		flex-shrink: 0;
	}

	.state-title {
		font-size: 13.5px;
		font-weight: 600;
		color: var(--text-primary);
	}

	.state-sub {
		margin: 4px 0 0;
		font-size: 12.5px;
		line-height: 1.55;
		color: var(--text-secondary);
		max-width: 56ch;
	}

	.detection-rows {
		display: flex;
		flex-direction: column;
	}

	.det-item {
		border-bottom: 1px solid var(--border-hairline);
	}

	.det-item:last-child {
		border-bottom: none;
	}

	.det-trigger {
		width: 100%;
		background: transparent;
		border: none;
		padding: 14px 18px;
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 16px;
		text-align: left;
		transition: background-color 0.1s ease;
	}

	.det-trigger:hover {
		background: var(--bg-elevated);
	}

	.det-left {
		display: flex;
		align-items: flex-start;
		gap: 11px;
		min-width: 0;
		flex: 1;
	}

	.det-left .status-dot {
		margin-top: 6px;
	}

	.det-copy {
		display: flex;
		flex-direction: column;
		gap: 3px;
		min-width: 0;
	}

	.det-title {
		font-size: 13.5px;
		font-weight: 500;
		color: var(--text-primary);
		line-height: 1.4;
	}

	.det-detail {
		font-size: 12.5px;
		line-height: 1.52;
		color: var(--text-secondary);
	}

	.det-right {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
		padding-top: 2px;
	}

	.det-meta {
		font-size: 11.5px;
		color: var(--text-muted);
		max-width: 190px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.det-meta.meta-danger {
		color: var(--viz-rose);
	}

	.det-meta.meta-warn {
		color: var(--viz-amber);
	}

	.det-chevron {
		color: var(--text-muted);
		transition: transform 0.14s ease;
	}

	.det-chevron.open {
		transform: rotate(90deg);
		color: var(--text-primary);
	}

	.evidence-well-wrap {
		padding: 0 18px 14px 36px;
	}

	.evidence-well {
		margin: 0;
		padding: 11px 13px;
		background: var(--bg-well);
		border: 1px solid var(--border-subtle);
		border-radius: 9px;
		font-size: 11.5px;
		line-height: 1.55;
		color: var(--text-secondary);
		overflow-x: auto;
	}

	/* Focus Modal */
	.modal-overlay {
		position: fixed;
		inset: 0;
		z-index: 80;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 28px;
	}

	.modal-backdrop-btn {
		position: fixed;
		inset: 0;
		background: rgba(9, 9, 11, 0.74);
		backdrop-filter: blur(5px);
		border: none;
		padding: 0;
		cursor: default;
	}

	.modal-shell {
		position: relative;
		z-index: 1;
		width: 100%;
		max-width: 1240px;
		height: 86vh;
		background: var(--bg-surface);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-xl);
		box-shadow:
			var(--card-specular),
			0 24px 64px rgba(0, 0, 0, 0.65);
		display: flex;
		flex-direction: column;
		overflow: hidden;
	}

	.modal-bar {
		padding: 14px 20px;
		background: var(--bg-chrome);
		border-bottom: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		flex-shrink: 0;
	}

	.modal-title {
		font-size: 14.5px;
		font-weight: 600;
		color: var(--text-primary);
	}

	.modal-controls {
		display: flex;
		align-items: center;
		gap: 10px;
	}

	.esc-hint {
		font-size: 11px;
		color: var(--text-muted);
		background: var(--bg-elevated);
		border: 1px solid var(--border-subtle);
		border-radius: 5px;
		padding: 2px 7px;
	}

	.modal-content {
		flex: 1;
		min-height: 0;
		display: flex;
		flex-direction: column;
		overflow: hidden;
	}

	/* Responsive Breakpoints */
	@media (max-width: 1080px) {
		.workbench-shell {
			grid-template-columns: 1fr;
		}

		.sidebar-pane {
			position: fixed;
			top: 54px;
			left: 0;
			bottom: 0;
			width: 268px;
			z-index: 35;
			transform: translateX(-100%);
			transition: transform 0.18s ease;
			border-right: 1px solid var(--border-subtle);
		}

		.sidebar-pane.mobile-open {
			transform: translateX(0);
		}

		.mobile-backdrop {
			display: block;
			position: fixed;
			inset: 54px 0 0 0;
			background: rgba(9, 9, 11, 0.65);
			border: none;
			z-index: 30;
		}

		.mobile-bar {
			display: flex;
			align-items: center;
			justify-content: space-between;
			padding: 10px 20px;
			border-bottom: 1px solid var(--border-hairline);
			background: var(--bg-chrome);
		}

		.span-7,
		.span-6,
		.span-5 {
			grid-column: span 12;
		}

		.mission-container {
			padding: 20px 20px 56px;
		}

		.entry-container {
			padding: 36px 20px 56px;
		}

		.scenarios-grid {
			grid-template-columns: 1fr;
		}
	}

	@media (max-width: 640px) {
		.modal-overlay {
			padding: 10px;
		}

		.modal-shell {
			height: 92vh;
		}
	}
</style>
