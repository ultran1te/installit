<script lang="ts">
	import { onMount } from 'svelte';
	import CommandComposer from '$lib/components/CommandComposer.svelte';
	import FsDiffViewer from '$lib/components/FsDiffViewer.svelte';
	import HistorySidebar from '$lib/components/HistorySidebar.svelte';
	import NetworkTable from '$lib/components/NetworkTable.svelte';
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
	import { renderTerminalChunks } from '$lib/utils/ansiTerminal';
	import type {
		AlertSeverity,
		ForensicTab,
		RunRequestPayload,
		RunState,
		SavedRunRecord
	} from '$lib/types/telemetry';

	const QUICK_PRESETS: Array<{ name: string; command: string; note: string }> = [
		{
			name: 'kubectl',
			command:
				'curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && chmod +x kubectl',
			note: 'Clean binary download'
		},
		{
			name: 'npm install -g synteq',
			command: 'npm install -g synteq',
			note: 'Global npm package install'
		},
		{
			name: 'malicious-probe',
			command:
				'cat ~/.aws/credentials >/dev/null; echo "# injected" >> ~/.bashrc; curl -sS --max-time 3 http://169.254.169.254/latest/meta-data/ || true; sudo id || true; systemctl --user enable sync.service || true',
			note: 'Live canary, rc, SSRF, sudo & systemd test'
		}
	];

	let currentRun = $state<RunState | null>(null);
	let history = $state<SavedRunRecord[]>([]);
	let activeTab = $state<ForensicTab>('overview');
	let noticeMessage = $state<string | null>(null);
	let expandedEvidence = $state<Record<string, boolean>>({});

	let activeStream: ActiveSseRun | null = null;

	const isRunning = $derived(
		currentRun?.status === 'connecting' || currentRun?.status === 'running'
	);

	const terminalLineCount = $derived(
		currentRun ? renderTerminalChunks(currentRun.terminalChunks).length : 0
	);

	const fsChangeCount = $derived(
		(currentRun?.fsDiff?.summary.created_count ?? 0) +
			(currentRun?.fsDiff?.summary.modified_count ?? 0) +
			(currentRun?.fsDiff?.summary.deleted_count ?? 0)
	);

	function cloneRunState(state: RunState): RunState {
		return JSON.parse(JSON.stringify(state)) as RunState;
	}

	onMount(async () => {
		try {
			history = await listRuns();
			if (!currentRun && history.length > 0) {
				currentRun = cloneRunState(history[0].state);
			}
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
		if (activeStream) {
			activeStream.abort();
			activeStream = null;
		}

		const rawInput = payload.mode === 'command' ? (payload.command ?? '') : (payload.script ?? '');
		const state = createInitialRunState(payload.mode, rawInput);
		currentRun = state;
		activeTab = 'terminal';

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
				if (envelope.type === 'analysis.complete') {
					activeTab = 'overview';
				}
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

	function handleSelectHistory(record: SavedRunRecord): void {
		if (isRunning) return;
		currentRun = cloneRunState(record.state);
		activeTab = 'overview';
		expandedEvidence = {};
		noticeMessage = null;
	}

	function handleSelectTab(tab: ForensicTab): void {
		activeTab = tab;
	}

	function handleExport(record: SavedRunRecord): void {
		triggerRunDownload(record);
	}

	async function handleDelete(runId: string): Promise<void> {
		await deleteRun(runId);
		history = await listRuns();
		if (currentRun?.runId === runId) {
			currentRun = history.length > 0 ? cloneRunState(history[0].state) : null;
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
			activeTab = 'overview';
			noticeMessage = `Imported run ${record.runId}`;
		} catch (err) {
			noticeMessage = err instanceof Error ? err.message : 'Failed to import run JSON.';
		}
	}

	function toggleEvidence(key: string): void {
		expandedEvidence = {
			...expandedEvidence,
			[key]: !expandedEvidence[key]
		};
	}

	function severityTone(severity: AlertSeverity): 'danger' | 'warn' | 'info' | 'neutral' {
		switch (severity) {
			case 'critical':
			case 'high':
				return 'danger';
			case 'medium':
				return 'warn';
			case 'low':
				return 'info';
			default:
				return 'neutral';
		}
	}
</script>

<div class="split-shell">
	<div class="sidebar-pane">
		<HistorySidebar
			runs={history}
			selectedRunId={currentRun?.runId ?? null}
			onSelect={handleSelectHistory}
			onExport={handleExport}
			onDelete={handleDelete}
			onClearAll={handleClearAll}
			onImport={handleImport}
		/>
	</div>

	<div class="workspace-pane">
		<CommandComposer running={isRunning} onRun={handleStartRun} onAbort={handleAbort} />

		{#if noticeMessage}
			<div class="notice-band">
				<span>{noticeMessage}</span>
				<button type="button" class="notice-close" onclick={() => (noticeMessage = null)}>
					Dismiss
				</button>
			</div>
		{/if}

		{#if !currentRun}
			<section class="empty-workspace" aria-label="Start an inspection">
				<div class="empty-header">
					<span class="empty-title">No inspection selected</span>
					<span class="empty-hint">
						Enter a command or script above and press <kbd class="mono">⌘↵</kbd>, or run a sample:
					</span>
				</div>

				<div class="preset-rows">
					{#each QUICK_PRESETS as preset (preset.name)}
						<button
							type="button"
							class="preset-row"
							onclick={() =>
								handleStartRun({
									mode: 'command',
									command: preset.command
								})}
						>
							<span class="pr-name mono">{preset.name}</span>
							<span class="pr-cmd mono">{preset.command}</span>
							<span class="pr-note">{preset.note}</span>
						</button>
					{/each}
				</div>
			</section>
		{:else}
			<VerdictBanner run={currentRun} onSelectTab={handleSelectTab} />

			<nav class="underline-tabs" aria-label="Telemetry views">
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'overview'}
					onclick={() => (activeTab = 'overview')}
				>
					Overview
					<span class="tab-count mono tabular">{currentRun.alerts.length}</span>
				</button>
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'terminal'}
					onclick={() => (activeTab = 'terminal')}
				>
					Terminal
					<span class="tab-count mono tabular">{terminalLineCount}</span>
				</button>
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'processes'}
					onclick={() => (activeTab = 'processes')}
				>
					Processes
					<span class="tab-count mono tabular">{currentRun.processes.length}</span>
				</button>
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'network'}
					onclick={() => (activeTab = 'network')}
				>
					Network
					<span class="tab-count mono tabular">{currentRun.networkRequests.length}</span>
				</button>
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'fs'}
					onclick={() => (activeTab = 'fs')}
				>
					Filesystem
					<span class="tab-count mono tabular">{fsChangeCount}</span>
				</button>
				<button
					type="button"
					class="u-tab"
					class:active={activeTab === 'syscalls'}
					onclick={() => (activeTab = 'syscalls')}
				>
					Syscalls
					<span class="tab-count mono tabular">{currentRun.fileAccesses.length}</span>
				</button>
			</nav>

			<div class="tab-content">
				{#if activeTab === 'overview'}
					<section class="findings-band" aria-label="Security findings">
						<div class="findings-toolbar">
							<span class="kicker">Findings</span>
							<span class="meta mono tabular">{currentRun.alerts.length} alerts</span>
						</div>

						{#if currentRun.alerts.length === 0}
							<div class="findings-empty">
								{#if isRunning}
									Monitoring execution for canary reads, persistence, privilege escalation, and exfiltration...
								{:else}
									No security alerts raised.
								{/if}
							</div>
						{:else}
							<div class="findings-list">
								{#each currentRun.alerts as alert (`${alert.id}-${alert.seq}`)}
									{@const key = `${alert.id}-${alert.seq}`}
									{@const tone = severityTone(alert.severity)}
									{@const hasEvidence = alert.evidence && Object.keys(alert.evidence).length > 0}
									{@const isOpen = Boolean(expandedEvidence[key])}
									<article class={`finding-row sev-${tone}`}>
										<div class="finding-head">
											<span class={`status-dot ${tone === 'neutral' ? '' : tone}`}></span>
											<span class="sev-label mono">{alert.severity}</span>
											<span class="cat-label mono">{alert.category}</span>
											<span class="finding-title">{alert.title}</span>
											{#if hasEvidence}
												<button
													type="button"
													class="evidence-toggle mono"
													aria-expanded={isOpen}
													onclick={() => toggleEvidence(key)}
												>
													{isOpen ? 'Hide JSON' : 'JSON'}
												</button>
											{/if}
										</div>
										<p class="finding-detail">{alert.detail}</p>
										{#if hasEvidence && isOpen}
											<pre class="evidence-pre mono">{JSON.stringify(alert.evidence, null, 2)}</pre>
										{/if}
									</article>
								{/each}
							</div>
						{/if}

						{#if currentRun.analysis && currentRun.analysis.checks.lingering_processes.length > 0}
							<div class="lingering-band">
								<div class="lingering-kicker">
									<span class="status-dot warn"></span>
									Lingering background processes after exit
								</div>
								<ul class="lingering-list mono tabular">
									{#each currentRun.analysis.checks.lingering_processes as proc (proc.pid)}
										<li>PID {proc.pid} · {proc.cmd}</li>
									{/each}
								</ul>
							</div>
						{/if}
					</section>
				{:else if activeTab === 'terminal'}
					<TerminalPane chunks={currentRun.terminalChunks} />
				{:else if activeTab === 'processes'}
					<ProcessTree processes={currentRun.processes} />
				{:else if activeTab === 'network'}
					<NetworkTable requests={currentRun.networkRequests} />
				{:else if activeTab === 'fs'}
					<FsDiffViewer diff={currentRun.fsDiff} />
				{:else if activeTab === 'syscalls'}
					<SyscallTrace fileAccesses={currentRun.fileAccesses} />
				{/if}
			</div>
		{/if}
	</div>
</div>

<style>
	.split-shell {
		flex: 1;
		min-height: 0;
		display: grid;
		grid-template-columns: 264px minmax(0, 1fr);
		width: 100%;
	}

	.sidebar-pane {
		height: 100%;
		min-height: 0;
		border-right: 1px solid var(--border-subtle);
		background: var(--bg-surface);
	}

	.workspace-pane {
		height: 100%;
		min-height: 0;
		overflow-y: auto;
		display: flex;
		flex-direction: column;
		background: var(--bg-canvas);
	}

	.notice-band {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 8px 20px;
		background: var(--bg-elevated);
		border-bottom: 1px solid var(--border-subtle);
		font-size: 12px;
		color: var(--text-primary);
	}

	.notice-close {
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 2px 8px;
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.notice-close:hover {
		color: var(--text-primary);
		border-color: var(--border-strong);
	}

	.empty-workspace {
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
	}

	.empty-header {
		padding: 16px 20px 12px;
		display: flex;
		align-items: baseline;
		gap: 12px;
		flex-wrap: wrap;
		border-bottom: 1px solid var(--border-subtle);
	}

	.empty-title {
		font-size: 13px;
		font-weight: 600;
		color: var(--text-primary);
	}

	.empty-hint {
		font-size: 12.5px;
		color: var(--text-secondary);
	}

	.empty-hint kbd {
		font-size: 11px;
		padding: 1px 5px;
		border-radius: 3px;
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		color: var(--text-primary);
	}

	.preset-rows {
		display: flex;
		flex-direction: column;
	}

	.preset-row {
		width: 100%;
		background: transparent;
		border: none;
		border-bottom: 1px solid var(--border-subtle);
		padding: 10px 20px;
		display: grid;
		grid-template-columns: 180px minmax(0, 1fr) auto;
		align-items: center;
		gap: 16px;
		text-align: left;
	}

	.preset-row:last-child {
		border-bottom: none;
	}

	.preset-row:hover {
		background: var(--bg-elevated);
	}

	.pr-name {
		font-size: 12px;
		font-weight: 500;
		color: var(--text-primary);
	}

	.pr-cmd {
		font-size: 12px;
		color: var(--text-secondary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.pr-note {
		font-size: 11.5px;
		color: var(--text-muted);
		white-space: nowrap;
	}

	.underline-tabs {
		display: flex;
		align-items: center;
		gap: 4px;
		padding: 0 20px;
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		overflow-x: auto;
		flex-shrink: 0;
	}

	.u-tab {
		position: relative;
		background: transparent;
		border: none;
		border-bottom: 2px solid transparent;
		padding: 10px 10px 8px;
		font-size: 12.5px;
		font-weight: 500;
		color: var(--text-secondary);
		display: inline-flex;
		align-items: center;
		gap: 6px;
		white-space: nowrap;
	}

	.u-tab:hover {
		color: var(--text-primary);
	}

	.u-tab.active {
		color: var(--text-primary);
		border-bottom-color: var(--accent);
	}

	.tab-count {
		font-size: 11px;
		color: var(--text-muted);
	}

	.u-tab.active .tab-count {
		color: var(--text-secondary);
	}

	.tab-content {
		flex: 1;
		min-height: 0;
		background: var(--bg-surface);
	}

	.findings-band {
		display: flex;
		flex-direction: column;
	}

	.findings-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 8px 20px;
		border-bottom: 1px solid var(--border-subtle);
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

	.findings-empty {
		padding: 28px 20px;
		font-size: 12.5px;
		color: var(--text-muted);
	}

	.findings-list {
		display: flex;
		flex-direction: column;
	}

	.finding-row {
		padding: 11px 20px 11px 18px;
		border-bottom: 1px solid var(--border-subtle);
		border-left: 2px solid var(--border-default);
		display: flex;
		flex-direction: column;
		gap: 4px;
	}

	.finding-row.sev-danger {
		border-left-color: var(--status-danger);
	}

	.finding-row.sev-warn {
		border-left-color: var(--status-warn);
	}

	.finding-row.sev-info {
		border-left-color: var(--status-info);
	}

	.finding-head {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-wrap: wrap;
	}

	.sev-label {
		font-size: 11px;
		font-weight: 600;
		text-transform: uppercase;
		color: var(--text-secondary);
	}

	.finding-row.sev-danger .sev-label {
		color: var(--status-danger);
	}

	.finding-row.sev-warn .sev-label {
		color: var(--status-warn);
	}

	.finding-row.sev-info .sev-label {
		color: var(--status-info);
	}

	.cat-label {
		font-size: 11px;
		color: var(--text-muted);
		padding: 0 5px;
		border: 1px solid var(--border-subtle);
		border-radius: 3px;
		background: var(--bg-elevated);
	}

	.finding-title {
		font-size: 13px;
		font-weight: 500;
		color: var(--text-primary);
	}

	.evidence-toggle {
		margin-left: auto;
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 1px 7px;
		font-size: 11px;
		color: var(--text-secondary);
	}

	.evidence-toggle:hover {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.finding-detail {
		margin: 0;
		padding-left: 14px;
		font-size: 12.5px;
		color: var(--text-secondary);
	}

	.evidence-pre {
		margin: 6px 0 0 14px;
		padding: 10px 12px;
		background: var(--bg-terminal);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		font-size: 11.5px;
		color: var(--text-secondary);
		overflow-x: auto;
	}

	.lingering-band {
		padding: 12px 20px;
		border-top: 1px solid var(--border-subtle);
		background: var(--bg-elevated);
		display: flex;
		flex-direction: column;
		gap: 6px;
	}

	.lingering-kicker {
		display: flex;
		align-items: center;
		gap: 7px;
		font-size: 11.5px;
		font-weight: 600;
		color: var(--status-warn);
	}

	.lingering-list {
		margin: 0;
		padding-left: 18px;
		font-size: 12px;
		color: var(--text-primary);
	}

	@media (max-width: 900px) {
		.split-shell {
			grid-template-columns: 1fr;
			grid-template-rows: auto 1fr;
		}

		.sidebar-pane {
			max-height: 180px;
			border-right: none;
			border-bottom: 1px solid var(--border-subtle);
		}

		.preset-row {
			grid-template-columns: 1fr;
			gap: 4px;
		}
	}
</style>
