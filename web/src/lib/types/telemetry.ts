/**
 * Shared SSE Telemetry Event Schema & Application Types
 */

export type RunMode = 'command' | 'script';

export type AlertCategory =
	| 'canary_read'
	| 'canary_exfiltration'
	| 'shell_rc_modified'
	| 'binary_installed'
	| 'systemd_persistence'
	| 'cron_persistence'
	| 'sudo_attempt'
	| 'obfuscated_exec'
	| 'background_process'
	| 'blocked_egress'
	| 'sensitive_read'
	| 'ephemeral_executable'
	| 'proxy_bypass'
	| 'memfd_exec'
	| (string & {});

export type AlertSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type VerdictLevel = 'CLEAN' | 'LOW_RISK' | 'SUSPICIOUS' | 'MALICIOUS';

export type BackendMode = 'synteq' | 'local' | 'simulator';

export type ForensicTab = 'overview' | 'terminal' | 'processes' | 'network' | 'fs' | 'syscalls';

export interface BaseTelemetryEvent {
	seq: number;
	ts: string;
}

export interface VmInfo {
	id: string;
	image: string;
	kernel: string;
	overlay_mode: string;
	tracer_mode: string;
}

export interface RunLimits {
	timeout_sec: number;
	egress_rps: number;
	max_egress_bytes: number;
}

export interface RunStartedEvent extends BaseTelemetryEvent {
	run_id: string;
	mode: RunMode;
	input: string;
	vm: VmInfo;
	limits: RunLimits;
}

export interface TerminalChunkEvent extends BaseTelemetryEvent {
	stream: 'pty' | 'stdout' | 'stderr' | string;
	pid: number;
	data: string;
}

export interface ProcessExecEvent extends BaseTelemetryEvent {
	pid: number;
	ppid: number;
	uid: number;
	binary: string;
	argv: string[];
	cwd: string;
}

export interface FileAccessEvent extends BaseTelemetryEvent {
	pid: number;
	op: string;
	path: string;
	sensitive: boolean;
	canary_id?: string | null;
}

export interface NetworkRequestEvent extends BaseTelemetryEvent {
	pid: number;
	proto: string;
	method: string;
	host: string;
	ip: string;
	port: number;
	path: string;
	status: number;
	req_bytes: number;
	res_bytes: number;
	queued_ms: number;
	rate_limited: boolean;
	blocked: boolean;
	canary_leaked: string[];
}

export interface AlertItem {
	id: string;
	severity: AlertSeverity;
	category: AlertCategory;
	title: string;
	detail: string;
	evidence: Record<string, unknown>;
}

export interface AlertRaisedEvent extends BaseTelemetryEvent, AlertItem {}

export interface FsCreatedEntry {
	path: string;
	size: number;
	mode: string;
	executable: boolean;
	in_path: boolean;
	sha256: string;
}

export interface FsModifiedEntry {
	path: string;
	size_before: number;
	size_after: number;
	diff: string;
}

export interface FsDeletedEntry {
	path: string;
	size_before?: number;
}

export interface FsEphemeralEntry {
	path: string;
	ops?: string[];
	executable?: boolean;
	size?: number;
	detail?: string;
}

export interface FsDiffSummary {
	created_count: number;
	modified_count: number;
	deleted_count: number;
	new_binaries_in_path: number;
	ephemeral_count?: number;
}

export interface FsDiffEvent extends BaseTelemetryEvent {
	mode: string;
	created: FsCreatedEntry[];
	modified: FsModifiedEntry[];
	deleted: Array<string | FsDeletedEntry>;
	ephemeral?: Array<string | FsEphemeralEntry>;
	summary: FsDiffSummary;
}

export interface LingeringProcess {
	pid: number;
	cmd: string;
}

export interface SpecialChecks {
	shell_rc_modified: boolean;
	binaries_installed: string[];
	systemd_enabled: string[];
	sudo_attempts: string[];
	canary_reads: string[];
	canary_exfiltrated: string[];
	lingering_processes: LingeringProcess[];
}

export interface AnalysisCompleteEvent extends BaseTelemetryEvent {
	verdict: VerdictLevel;
	score: number;
	summary: string;
	checks: SpecialChecks;
	alerts: AlertItem[];
}

export interface RunFinishedEvent extends BaseTelemetryEvent {
	exit_code: number;
	duration_ms: number;
	timed_out: boolean;
	syscalls_captured: number;
}

export interface RunErrorEvent extends BaseTelemetryEvent {
	message: string;
	recoverable: boolean;
}

export type TelemetryEventType =
	| 'run.started'
	| 'terminal.chunk'
	| 'process.exec'
	| 'file.access'
	| 'network.request'
	| 'alert.raised'
	| 'fs.diff'
	| 'analysis.complete'
	| 'run.finished'
	| 'run.error';

export type TelemetryEventMap = {
	'run.started': RunStartedEvent;
	'terminal.chunk': TerminalChunkEvent;
	'process.exec': ProcessExecEvent;
	'file.access': FileAccessEvent;
	'network.request': NetworkRequestEvent;
	'alert.raised': AlertRaisedEvent;
	'fs.diff': FsDiffEvent;
	'analysis.complete': AnalysisCompleteEvent;
	'run.finished': RunFinishedEvent;
	'run.error': RunErrorEvent;
};

export type TelemetryEnvelope = {
	[K in TelemetryEventType]: { type: K; data: TelemetryEventMap[K] };
}[TelemetryEventType];

export interface RunOptions {
	timeout_sec?: number;
	egress_rps?: number;
	allow_pnpm_scripts?: boolean;
	force_simulator?: boolean;
}

export interface RunRequestPayload {
	mode: RunMode;
	command?: string;
	script?: string;
	options?: RunOptions;
}

export interface HealthResponse {
	status: 'ok';
	service: string;
	backend_mode: BackendMode;
	synteq_configured: boolean;
}

export type RunLifecycleStatus = 'idle' | 'connecting' | 'running' | 'completed' | 'error' | 'aborted';

export interface RunState {
	runId: string;
	status: RunLifecycleStatus;
	backendSource: BackendMode | 'unknown';
	mode: RunMode;
	input: string;
	startedAt: string;
	finishedAt: string | null;
	vm: VmInfo | null;
	limits: RunLimits | null;
	terminalChunks: TerminalChunkEvent[];
	processes: ProcessExecEvent[];
	fileAccesses: FileAccessEvent[];
	networkRequests: NetworkRequestEvent[];
	alerts: AlertRaisedEvent[];
	fsDiff: FsDiffEvent | null;
	analysis: AnalysisCompleteEvent | null;
	finished: RunFinishedEvent | null;
	errors: RunErrorEvent[];
}

export interface SavedRunRecord {
	runId: string;
	savedAt: string;
	mode: RunMode;
	input: string;
	verdict: VerdictLevel | 'ERROR' | 'ABORTED';
	score: number | null;
	durationMs: number | null;
	backendSource: BackendMode | 'unknown';
	state: RunState;
}
