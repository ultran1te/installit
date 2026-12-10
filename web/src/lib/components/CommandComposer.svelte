<script lang="ts">
	import type { RunMode, RunRequestPayload } from '$lib/types/telemetry';

	interface Props {
		running?: boolean;
		onRun: (payload: RunRequestPayload) => void;
	}

	let { running = false, onRun }: Props = $props();

	let mode = $state<RunMode>('command');
	let commandText = $state('');
	let scriptText = $state('#!/usr/bin/env bash\nset -euo pipefail\n\n');
	let uploadedFileName = $state<string | null>(null);
	let isDragging = $state(false);
	let showOptions = $state(false);

	let timeoutSec = $state(90);
	let egressRps = $state(5);
	let allowPnpmScripts = $state(false);
	let forceSimulator = $state(false);

	const hasCustomOptions = $derived(
		Number(timeoutSec) !== 90 ||
			Number(egressRps) !== 5 ||
			allowPnpmScripts ||
			forceSimulator
	);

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

<form class="composer-card" onsubmit={handleSubmit}>
	<div class="composer-head">
		<div class="seg-track" role="tablist" aria-label="Input mode">
			<button
				type="button"
				role="tab"
				aria-selected={mode === 'command'}
				class="seg-thumb"
				class:active={mode === 'command'}
				onclick={() => (mode = 'command')}
			>
				Command
			</button>
			<button
				type="button"
				role="tab"
				aria-selected={mode === 'script'}
				class="seg-thumb"
				class:active={mode === 'script'}
				onclick={() => (mode = 'script')}
			>
				Script
			</button>
		</div>

		<button
			type="button"
			class="options-toggle"
			aria-expanded={showOptions}
			onclick={() => (showOptions = !showOptions)}
		>
			{#if hasCustomOptions}
				<span class="status-dot info" aria-hidden="true"></span>
			{/if}
			<span>Options</span>
			<svg
				class="caret"
				class:open={showOptions}
				width="12"
				height="12"
				viewBox="0 0 12 12"
				fill="none"
				aria-hidden="true"
			>
				<path
					d="M3 4.5L6 7.5L9 4.5"
					stroke="currentColor"
					stroke-width="1.4"
					stroke-linecap="round"
					stroke-linejoin="round"
				/>
			</svg>
		</button>
	</div>

	<div class="composer-body">
		{#if mode === 'command'}
			<div class="input-well">
				<span class="prompt-gutter mono" aria-hidden="true">$</span>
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
		{:else}
			<div
				class="script-well"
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
				<div class="script-bar">
					<label class="upload-btn">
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
						<span class="file-meta">Drop a script here or paste directly</span>
					{/if}
					<kbd class="shortcut-hint mono">⌘↵</kbd>
				</div>
				<textarea
					class="script-textarea mono"
					rows="7"
					bind:value={scriptText}
					onkeydown={handleKeydown}
					disabled={running}
					placeholder="#!/usr/bin/env bash"
					aria-label="Shell script contents"
				></textarea>
			</div>
		{/if}
	</div>

	{#if showOptions}
		<div class="options-drawer">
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
				<span>Force simulator</span>
			</label>
		</div>
	{/if}

	<div class="composer-foot">
		<span class="foot-note">
			<span class="status-dot clean"></span>
			Ephemeral microVM · Honeypot canaries active
		</span>

		<button type="submit" class="btn-primary" disabled={!canSubmit}>
			<svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
				<path d="M3 2.25L9.75 6L3 9.75V2.25Z" fill="currentColor" />
			</svg>
			Run inspection
		</button>
	</div>
</form>

<style>
	.composer-card {
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-xl);
		box-shadow: var(--card-specular), var(--card-shadow);
		overflow: hidden;
	}

	.composer-head {
		padding: 14px 20px;
		border-bottom: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		flex-wrap: wrap;
	}

	.options-toggle {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-md);
		padding: 5px 10px;
		font-size: 12.5px;
		font-weight: 500;
		color: var(--text-secondary);
		transition:
			color 0.12s ease,
			background-color 0.12s ease,
			border-color 0.12s ease;
	}

	.options-toggle:hover {
		background: var(--bg-elevated);
		border-color: var(--border-subtle);
		color: var(--text-primary);
	}

	.caret {
		transition: transform 0.15s ease;
	}

	.caret.open {
		transform: rotate(180deg);
	}

	.composer-body {
		padding: 20px;
	}

	.input-well {
		display: flex;
		align-items: center;
		background: var(--bg-well);
		border: 1px solid var(--border-default);
		border-radius: 10px;
		height: 50px;
		padding: 0 14px;
		gap: 10px;
		transition:
			border-color 0.14s ease,
			box-shadow 0.14s ease;
	}

	.input-well:hover {
		border-color: var(--border-strong);
	}

	.input-well:focus-within {
		border-color: var(--viz-blue-border);
		box-shadow: 0 0 0 3px rgba(96, 165, 250, 0.14);
	}

	.prompt-gutter {
		color: var(--text-muted);
		font-size: 13.5px;
		font-weight: 500;
		user-select: none;
		flex-shrink: 0;
	}

	.cmd-input {
		flex: 1;
		min-width: 0;
		background: transparent;
		border: none;
		outline: none;
		font-size: 13px;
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
		border-radius: 5px;
		padding: 2px 6px;
		flex-shrink: 0;
	}

	.script-well {
		display: flex;
		flex-direction: column;
		border: 1px solid var(--border-default);
		border-radius: 10px;
		background: var(--bg-well);
		overflow: hidden;
		transition:
			border-color 0.14s ease,
			box-shadow 0.14s ease;
	}

	.script-well:focus-within,
	.script-well.dragging {
		border-color: var(--viz-blue-border);
		box-shadow: 0 0 0 3px rgba(96, 165, 250, 0.14);
	}

	.script-bar {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 10px 14px;
		background: var(--bg-surface-alt);
		border-bottom: 1px solid var(--border-hairline);
		flex-wrap: wrap;
	}

	.upload-btn {
		display: inline-flex;
		align-items: center;
		padding: 4px 10px;
		border: 1px solid var(--border-default);
		border-radius: 6px;
		background: var(--bg-elevated);
		font-size: 12px;
		font-weight: 500;
		color: var(--text-primary);
		cursor: pointer;
	}

	.upload-btn:hover {
		border-color: var(--border-strong);
		background: var(--bg-active);
	}

	.upload-btn input {
		display: none;
	}

	.file-meta {
		font-size: 12px;
		color: var(--text-muted);
		margin-right: auto;
	}

	.script-textarea {
		width: 100%;
		border: none;
		background: transparent;
		color: var(--text-primary);
		padding: 14px;
		font-size: 12.5px;
		line-height: 1.6;
		resize: vertical;
		outline: none;
	}

	.script-textarea:focus-visible {
		outline: none;
	}

	.options-drawer {
		padding: 14px 20px;
		background: var(--bg-track);
		border-top: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		gap: 22px;
		flex-wrap: wrap;
	}

	.opt-item {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-size: 12.5px;
		color: var(--text-secondary);
	}

	.opt-label {
		color: var(--text-muted);
	}

	.opt-num {
		width: 68px;
		height: 30px;
		background: var(--bg-surface);
		border: 1px solid var(--border-default);
		border-radius: 6px;
		padding: 0 8px;
		font-size: 12px;
		color: var(--text-primary);
	}

	.opt-check {
		display: inline-flex;
		align-items: center;
		gap: 7px;
		font-size: 12.5px;
		color: var(--text-secondary);
		cursor: pointer;
	}

	.opt-check input {
		accent-color: var(--viz-blue);
	}

	.composer-foot {
		padding: 14px 20px;
		border-top: 1px solid var(--border-hairline);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
		flex-wrap: wrap;
	}

	.foot-note {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-size: 12px;
		color: var(--text-muted);
	}

	.btn-primary {
		display: inline-flex;
		align-items: center;
		gap: 7px;
		background: var(--cta-bg);
		color: var(--cta-text);
		border: 1px solid var(--cta-bg);
		border-radius: var(--radius-md);
		padding: 0 16px;
		height: 36px;
		font-size: 13px;
		font-weight: 600;
		white-space: nowrap;
		transition:
			background-color 0.12s ease,
			transform 0.08s ease;
	}

	.btn-primary:hover:not(:disabled) {
		background: var(--cta-hover);
		border-color: var(--cta-hover);
	}

	.btn-primary:active:not(:disabled) {
		transform: translateY(1px);
	}
</style>
