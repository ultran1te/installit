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
				return 'Synteq';
			case 'local':
				return 'Local';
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
				width="20"
				height="20"
				viewBox="0 0 20 20"
				fill="none"
				aria-hidden="true"
			>
				<rect x="1.5" y="1.5" width="17" height="17" rx="3" stroke="currentColor" stroke-width="1.5" />
				<path
					d="M6 7.25L9 10L6 12.75"
					stroke="#F6821F"
					stroke-width="1.75"
					stroke-linecap="round"
					stroke-linejoin="round"
				/>
				<line
					x1="10.5"
					y1="12.75"
					x2="14.25"
					y2="12.75"
					stroke="currentColor"
					stroke-width="1.5"
					stroke-linecap="round"
				/>
			</svg>
			<span class="brand-name">installit</span>
			<span class="brand-domain mono">.mowalker.ai</span>
		</div>

		<div class="topbar-right">
			<span class="backend-indicator mono" title="Active execution backend">
				<span
					class="status-dot"
					class:clean={data.backendMode === 'synteq'}
					class:info={data.backendMode === 'local'}
				></span>
				{formatBackendLabel(data.backendMode)}
			</span>
			<span class="topbar-sep" aria-hidden="true"></span>
			<span class="user-label mono" title="Authenticated via HTTP Basic Auth">{data.user}</span>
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
		height: 48px;
		padding: 0 16px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
		flex-shrink: 0;
	}

	.brand {
		display: flex;
		align-items: center;
		gap: 8px;
	}

	.brand-mark {
		color: var(--text-primary);
		flex-shrink: 0;
	}

	.brand-name {
		font-size: 14px;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--text-primary);
	}

	.brand-domain {
		font-size: 12px;
		color: var(--text-muted);
	}

	.topbar-right {
		display: flex;
		align-items: center;
		gap: 12px;
	}

	.backend-indicator {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 11.5px;
		color: var(--text-secondary);
	}

	.topbar-sep {
		width: 1px;
		height: 14px;
		background: var(--border-subtle);
	}

	.user-label {
		font-size: 12px;
		color: var(--text-secondary);
	}

	.shell-body {
		flex: 1;
		min-height: 0;
		display: flex;
		overflow: hidden;
	}
</style>
