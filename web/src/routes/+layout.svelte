<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { LayoutData } from './$types';
	import type { BackendMode } from '$lib/types/telemetry';
	import '../app.css';

	interface Props {
		data: LayoutData;
		children: Snippet;
	}

	let { data, children }: Props = $props();

	function formatBackendLabel(mode: BackendMode): string {
		switch (mode) {
			case 'synteq':
				return 'Synteq microVM';
			case 'local':
				return 'Local sandbox';
			default:
				return 'Simulator';
		}
	}
</script>

<div class="app-shell">
	<header class="topbar">
		<div class="brand">
			<svg
				class="brand-mark"
				width="22"
				height="22"
				viewBox="0 0 22 22"
				fill="none"
				aria-hidden="true"
			>
				<rect
					x="1.5"
					y="1.5"
					width="19"
					height="19"
					rx="5.5"
					fill="#1F1F23"
					stroke="rgba(255,255,255,0.12)"
					stroke-width="1.2"
				/>
				<path
					d="M6.75 8L9.75 11L6.75 14"
					stroke="#60A5FA"
					stroke-width="1.7"
					stroke-linecap="round"
					stroke-linejoin="round"
				/>
				<line
					x1="11.25"
					y1="14"
					x2="15"
					y2="14"
					stroke="#F4F4F5"
					stroke-width="1.6"
					stroke-linecap="round"
				/>
			</svg>
			<span class="brand-name">installit</span>
			<span class="brand-domain mono">.mowalker.ai</span>
		</div>

		<div class="topbar-right">
			<span class="backend-pill" title="Active execution backend">
				<span
					class="status-dot"
					class:clean={data.backendMode === 'synteq'}
					class:info={data.backendMode === 'local'}
					class:warn={data.backendMode === 'simulator'}
				></span>
				{formatBackendLabel(data.backendMode)}
			</span>
			<span class="user-pill mono" title="Authenticated via HTTP Basic Auth">{data.user}</span>
		</div>
	</header>

	<main class="shell-body">
		{@render children()}
	</main>
</div>

<style>
	.app-shell {
		height: 100vh;
		display: flex;
		flex-direction: column;
		overflow: hidden;
		background: var(--bg-canvas);
	}

	.topbar {
		height: 54px;
		padding: 0 22px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
		background: var(--bg-chrome);
		border-bottom: 1px solid var(--border-hairline);
		flex-shrink: 0;
		z-index: 40;
	}

	.brand {
		display: flex;
		align-items: center;
		gap: 9px;
	}

	.brand-mark {
		flex-shrink: 0;
	}

	.brand-name {
		font-size: 15px;
		font-weight: 600;
		letter-spacing: -0.02em;
		color: var(--text-primary);
	}

	.brand-domain {
		font-size: 12px;
		color: var(--text-muted);
	}

	.topbar-right {
		display: flex;
		align-items: center;
		gap: 10px;
	}

	.backend-pill {
		display: inline-flex;
		align-items: center;
		gap: 7px;
		padding: 4px 11px;
		border-radius: var(--radius-pill);
		background: var(--bg-surface);
		border: 1px solid var(--border-subtle);
		font-size: 12px;
		color: var(--text-secondary);
	}

	.user-pill {
		padding: 4px 10px;
		border-radius: var(--radius-pill);
		background: var(--bg-track);
		border: 1px solid var(--border-hairline);
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.shell-body {
		flex: 1;
		min-height: 0;
		display: flex;
		overflow: hidden;
	}
</style>
