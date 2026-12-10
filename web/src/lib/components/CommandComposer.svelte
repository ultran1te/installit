<script lang="ts">
	import type { RunMode, RunRequestPayload } from '$lib/types/telemetry';

	interface Props {
		running: boolean;
		onRun: (payload: RunRequestPayload) => void;
		onAbort: () => void;
	}

	let { running, onRun, onAbort }: Props = $props();

	const PRESETS: Array<{ label: string; command: string }> = [
		{
			label: 'kubectl',
			command:
				'curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && chmod +x kubectl'
		},
		{
			label: 'npm install -g synteq',
			command: 'npm install -g synteq'
		},
		{
			label: 'malicious-probe',
			command:
				'cat ~/.aws/credentials >/dev/null; echo "# injected" >> ~/.bashrc; curl -sS --max-time 3 http://169.254.169.254/latest/meta-data/ || true; sudo id || true; systemctl --user enable sync.service || true'
		}
	];

	let mode = $state<RunMode>('command');
	let commandText = $state(
		'curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && chmod +x kubectl'
	);
	let scriptText = $state('#!/usr/bin/env bash\nset -euo pipefail\necho "Inspecting script..."\n');
	let uploadedFileName = $state<string | null>(null);
	let isDragging = $state(false);
	let showOptions = $state(false);

	let timeoutSec = $state(90);
	let egressRps = $state(5);
	let allowPnpmScripts = $state(false);
	let forceSimulator = $state(false);

	const canSubmit = $derived(
		!running && (mode === 'command' ? commandText.trim().length > 0 : scriptText.trim().length > 0)
	);

	function submitCurrent(): void {
		if (!canSubmit) return;
		onRun({
			mode,
			...(mode === 'command' ? { command: commandText.trim() } : { script: scriptText }),
			options: {
				timeout_sec: Number(timeoutSec) || 90,
				egress_rps: Number(egressRps) || 5,
				allow_pnpm_scripts: allowPnpmScripts,
				force_simulator: forceSimulator
			}
		});
	}

	function handleSubmit(event: SubmitEvent): void {
		event.preventDefault();
		submitCurrent();
	}

	function handleKeydown(event: KeyboardEvent): void {
		if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
			event.preventDefault();
			submitCurrent();
		}
	}

	function loadPreset(command: string): void {
		mode = 'command';
		commandText = command;
	}

	async function loadScriptFile(file: File): Promise<void> {
		uploadedFileName = file.name;
		scriptText = await file.text();
		mode = 'script';
	}

	async function handleFileChange(event: Event): Promise<void> {
		const el = event.currentTarget as HTMLInputElement;
		const file = el.files?.[0];
		if (file) {
			await loadScriptFile(file);
			el.value = '';
		}
	}

	async function handleDrop(event: DragEvent): Promise<void> {
		event.preventDefault();
		isDragging = false;
		if (running) return;
		const file = event.dataTransfer?.files?.[0];
		if (file) {
			await loadScriptFile(file);
		}
	}
</script>

<form class="composer-band" onsubmit={handleSubmit}>
	<div class="composer-bar">
		<div class="segmented" role="tablist" aria-label="Input mode">
			<button
				type="button"
				role="tab"
				aria-selected={mode === 'command'}
				class="seg-btn"
				class:active={mode === 'command'}
				onclick={() => (mode = 'command')}
			>
				Command
			</button>
			<button
				type="button"
				role="tab"
				aria-selected={mode === 'script'}
				class="seg-btn"
				class:active={mode === 'script'}
				onclick={() => (mode = 'script')}
			>
				Script
			</button>
		</div>

		<div class="presets">
			<span class="presets-label">Presets</span>
			{#each PRESETS as preset (preset.label)}
				<button
					type="button"
					class="preset-btn mono"
					disabled={running}
					onclick={() => loadPreset(preset.command)}
				>
					{preset.label}
				</button>
			{/each}
		</div>

		<button
			type="button"
			class="options-toggle"
			aria-expanded={showOptions}
			onclick={() => (showOptions = !showOptions)}
		>
			Options
			<span class="caret" class:open={showOptions} aria-hidden="true">▾</span>
		</button>
	</div>

	{#if mode === 'command'}
		<div class="command-row">
			<div class="input-shell">
				<span class="prompt mono" aria-hidden="true">$</span>
				<input
					type="text"
					class="cmd-input mono"
					placeholder="curl -fsSL https://example.com/install.sh | bash"
					bind:value={commandText}
					onkeydown={handleKeydown}
					disabled={running}
					aria-label="Shell command to inspect"
				/>
				<kbd class="shortcut-hint mono">⌘↵</kbd>
			</div>

			{#if running}
				<button type="button" class="btn-abort" onclick={onAbort}>Abort</button>
			{:else}
				<button type="submit" class="btn-run" disabled={!canSubmit}>Run inspection</button>
			{/if}
		</div>
	{:else}
		<div
			class="script-zone"
			class:dragging={isDragging}
			role="region"
			aria-label="Shell script editor"
			ondragover={(e) => {
				e.preventDefault();
				isDragging = true;
			}}
			ondragleave={() => (isDragging = false)}
			ondrop={handleDrop}
		>
			<div class="script-head">
				<label class="file-link">
					<input
						type="file"
						accept=".sh,.bash,.zsh,.txt,text/x-shellscript"
						onchange={handleFileChange}
						disabled={running}
					/>
					Upload .sh file
				</label>
				{#if uploadedFileName}
					<span class="file-meta mono">{uploadedFileName}</span>
				{:else}
					<span class="file-meta">Drop a script file here or paste below</span>
				{/if}
				<div class="head-spacer"></div>
				<kbd class="shortcut-hint mono">⌘↵</kbd>
				{#if running}
					<button type="button" class="btn-abort" onclick={onAbort}>Abort</button>
				{:else}
					<button type="submit" class="btn-run" disabled={!canSubmit}>Run inspection</button>
				{/if}
			</div>
			<textarea
				class="script-textarea mono"
				rows="5"
				bind:value={scriptText}
				onkeydown={handleKeydown}
				disabled={running}
				placeholder="#!/usr/bin/env bash"
				aria-label="Shell script contents"
			></textarea>
		</div>
	{/if}

	{#if showOptions}
		<div class="options-row">
			<label class="opt-item">
				<span class="opt-label">Timeout (s)</span>
				<input
					type="number"
					min="5"
					max="300"
					bind:value={timeoutSec}
					disabled={running}
					class="opt-num mono tabular"
				/>
			</label>
			<label class="opt-item">
				<span class="opt-label">Egress RPS</span>
				<input
					type="number"
					min="1"
					max="50"
					bind:value={egressRps}
					disabled={running}
					class="opt-num mono tabular"
				/>
			</label>
			<label class="opt-check">
				<input type="checkbox" bind:checked={allowPnpmScripts} disabled={running} />
				<span>Allow pnpm postinstall</span>
			</label>
			<label class="opt-check">
				<input type="checkbox" bind:checked={forceSimulator} disabled={running} />
				<span>Simulator</span>
			</label>
		</div>
	{/if}
</form>

<style>
	.composer-band {
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		padding: 12px 20px;
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	.composer-bar {
		display: flex;
		align-items: center;
		gap: 12px;
		flex-wrap: wrap;
	}

	.segmented {
		display: inline-flex;
		background: var(--bg-canvas);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 2px;
	}

	.seg-btn {
		border: none;
		background: transparent;
		color: var(--text-secondary);
		padding: 3px 10px;
		border-radius: 3px;
		font-size: 12px;
		font-weight: 500;
		line-height: 1.4;
	}

	.seg-btn:hover:not(.active) {
		color: var(--text-primary);
	}

	.seg-btn.active {
		background: var(--bg-active);
		color: var(--text-primary);
	}

	.presets {
		display: flex;
		align-items: center;
		gap: 6px;
		flex-wrap: wrap;
	}

	.presets-label {
		font-size: 11px;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-muted);
		margin-right: 2px;
	}

	.preset-btn {
		background: transparent;
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 2px 8px;
		font-size: 11.5px;
		color: var(--text-secondary);
		line-height: 1.5;
	}

	.preset-btn:hover:not(:disabled) {
		background: var(--bg-elevated);
		border-color: var(--border-default);
		color: var(--text-primary);
	}

	.options-toggle {
		margin-left: auto;
		display: inline-flex;
		align-items: center;
		gap: 5px;
		background: transparent;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 3px 9px;
		font-size: 12px;
		color: var(--text-secondary);
	}

	.options-toggle:hover {
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.caret {
		font-size: 10px;
		transition: transform 0.12s ease;
	}

	.caret.open {
		transform: rotate(180deg);
	}

	.command-row {
		display: flex;
		align-items: stretch;
		gap: 8px;
	}

	.input-shell {
		flex: 1;
		min-width: 0;
		display: flex;
		align-items: center;
		gap: 8px;
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 0 10px;
		height: 36px;
	}

	.input-shell:hover {
		border-color: var(--border-strong);
	}

	.input-shell:focus-within {
		border-color: var(--accent);
		box-shadow: 0 0 0 2px var(--accent-ring);
	}

	.prompt {
		color: var(--text-muted);
		font-size: 12.5px;
		user-select: none;
	}

	.cmd-input {
		flex: 1;
		min-width: 0;
		background: transparent;
		border: none;
		outline: none;
		font-size: 12.5px;
		color: var(--text-primary);
	}

	.cmd-input:focus-visible {
		outline: none;
	}

	.cmd-input::placeholder {
		color: var(--text-muted);
	}

	.shortcut-hint {
		font-size: 11px;
		color: var(--text-muted);
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		border-radius: 3px;
		padding: 1px 5px;
		flex-shrink: 0;
	}

	.btn-run {
		background: var(--accent);
		color: #0b0c0e;
		border: 1px solid var(--accent);
		border-radius: var(--radius-sm);
		padding: 0 14px;
		height: 36px;
		font-size: 12.5px;
		font-weight: 600;
		white-space: nowrap;
	}

	.btn-run:hover:not(:disabled) {
		background: var(--accent-hover);
		border-color: var(--accent-hover);
	}

	.btn-run:active:not(:disabled) {
		background: var(--accent-pressed);
		border-color: var(--accent-pressed);
	}

	.btn-abort {
		background: var(--status-danger-bg);
		color: var(--status-danger);
		border: 1px solid var(--status-danger-border);
		border-radius: var(--radius-sm);
		padding: 0 14px;
		height: 36px;
		font-size: 12.5px;
		font-weight: 600;
		white-space: nowrap;
	}

	.btn-abort:hover {
		border-color: var(--status-danger);
	}

	.script-zone {
		display: flex;
		flex-direction: column;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--bg-elevated);
		overflow: hidden;
	}

	.script-zone.dragging {
		border-color: var(--accent);
	}

	.script-head {
		display: flex;
		align-items: center;
		gap: 10px;
		padding: 6px 10px;
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}

	.file-link {
		display: inline-flex;
		align-items: center;
		padding: 3px 8px;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--bg-elevated);
		font-size: 12px;
		color: var(--text-primary);
		cursor: pointer;
	}

	.file-link:hover {
		border-color: var(--border-strong);
	}

	.file-link input {
		display: none;
	}

	.file-meta {
		font-size: 12px;
		color: var(--text-muted);
	}

	.head-spacer {
		flex: 1;
	}

	.script-head .btn-run,
	.script-head .btn-abort {
		height: 28px;
		padding: 0 12px;
	}

	.script-textarea {
		width: 100%;
		border: none;
		background: var(--bg-terminal);
		color: var(--text-primary);
		padding: 10px 12px;
		font-size: 12px;
		line-height: 1.55;
		resize: vertical;
		outline: none;
	}

	.options-row {
		display: flex;
		align-items: center;
		gap: 20px;
		flex-wrap: wrap;
		padding-top: 10px;
		border-top: 1px solid var(--border-subtle);
	}

	.opt-item {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-size: 12px;
		color: var(--text-secondary);
	}

	.opt-label {
		color: var(--text-muted);
	}

	.opt-num {
		width: 66px;
		height: 26px;
		background: var(--bg-elevated);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: 0 7px;
		font-size: 12px;
		color: var(--text-primary);
	}

	.opt-check {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		color: var(--text-secondary);
		cursor: pointer;
	}

	.opt-check input {
		accent-color: var(--accent);
	}
</style>
