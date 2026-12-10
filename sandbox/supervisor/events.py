"""Typed SSE telemetry event dataclasses and serializer for installit.mowalker.ai.

Adheres strictly to docs/protocol.md SSE Telemetry Event Schema.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import secrets
from typing import Any, Literal

EventType = Literal[
    "run.started",
    "terminal.chunk",
    "process.exec",
    "file.access",
    "network.request",
    "alert.raised",
    "fs.diff",
    "analysis.complete",
    "run.finished",
    "run.error",
]

AlertSeverity = Literal["info", "low", "medium", "high", "critical"]

AlertCategory = Literal[
    "canary_read",
    "canary_exfiltration",
    "shell_rc_modified",
    "binary_installed",
    "systemd_persistence",
    "cron_persistence",
    "sudo_attempt",
    "priv_escalation",
    "exploit_syscall",
    "obfuscated_exec",
    "background_process",
    "blocked_egress",
    "sensitive_read",
]

Verdict = Literal["CLEAN", "LOW_RISK", "SUSPICIOUS", "MALICIOUS"]

VALID_ALERT_CATEGORIES: frozenset[str] = frozenset(
    {
        "canary_read",
        "canary_exfiltration",
        "shell_rc_modified",
        "binary_installed",
        "systemd_persistence",
        "cron_persistence",
        "sudo_attempt",
        "priv_escalation",
        "exploit_syscall",
        "obfuscated_exec",
        "background_process",
        "blocked_egress",
        "sensitive_read",
    }
)

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def generate_run_id() -> str:
    """Generate a sortable-looking unique run identifier."""
    ts_part = hex(int(datetime.now(timezone.utc).timestamp() * 1000))[2:].upper()
    rand_part = secrets.token_hex(5).upper()
    return f"run_{ts_part}{rand_part}"


def format_sse(event_type: str, payload: dict[str, Any] | Any) -> str:
    """Format a telemetry event into standard Server-Sent Events framing."""
    if hasattr(payload, "to_dict"):
        data = payload.to_dict()
    elif hasattr(payload, "__dataclass_fields__"):
        data = asdict(payload)
    else:
        data = payload
    serialized = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_type}\ndata: {serialized}\n\n"


@dataclass
class BaseEvent:
    seq: int
    ts: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VMInfo:
    id: str
    image: str
    kernel: str
    overlay_mode: str
    tracer_mode: str


@dataclass
class RunLimits:
    timeout_sec: int
    egress_rps: float
    max_egress_bytes: int


@dataclass
class RunStartedEvent(BaseEvent):
    run_id: str
    mode: Literal["command", "script"]
    input: str
    vm: VMInfo
    limits: RunLimits


@dataclass
class TerminalChunkEvent(BaseEvent):
    stream: Literal["pty", "stdout", "stderr", "pipe"]
    pid: int
    data: str


@dataclass
class ProcessExecEvent(BaseEvent):
    pid: int
    ppid: int
    uid: int
    binary: str
    argv: list[str]
    cwd: str


@dataclass
class FileAccessEvent(BaseEvent):
    pid: int
    op: Literal["read", "write", "readwrite", "chmod", "unlink", "rename"]
    path: str
    sensitive: bool = False
    canary_id: str | None = None


@dataclass
class NetworkRequestEvent(BaseEvent):
    pid: int
    proto: Literal["http", "https", "tcp"]
    method: str
    host: str
    ip: str
    port: int
    path: str
    status: int
    req_bytes: int
    res_bytes: int
    queued_ms: int = 0
    rate_limited: bool = False
    blocked: bool = False
    canary_leaked: list[str] = field(default_factory=list)


@dataclass
class AlertRaisedEvent(BaseEvent):
    id: str
    severity: AlertSeverity
    category: AlertCategory
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class FsDiffEvent(BaseEvent):
    mode: str
    created: list[dict[str, Any]]
    modified: list[dict[str, Any]]
    deleted: list[dict[str, Any]]
    summary: dict[str, int]
    ephemeral: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class AnalysisCompleteEvent(BaseEvent):
    verdict: Verdict
    score: int
    summary: str
    checks: dict[str, Any]
    alerts: list[dict[str, Any]]


@dataclass
class RunFinishedEvent(BaseEvent):
    exit_code: int
    duration_ms: int
    timed_out: bool
    syscalls_captured: int


@dataclass
class RunErrorEvent(BaseEvent):
    message: str
    recoverable: bool = False


class EventFactory:
    """Creates strictly sequenced telemetry events with UTC timestamps."""

    def __init__(self) -> None:
        self._seq = 0
        self._alert_seq = 0

    @property
    def seq(self) -> int:
        return self._seq

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def next_alert_id(self) -> str:
        self._alert_seq += 1
        return f"al_{self._alert_seq:02d}"

    def make(self, event_type: EventType, **fields: Any) -> tuple[EventType, dict[str, Any]]:
        """Build a sequenced event payload dict matching the SSE protocol."""
        seq = self.next_seq()
        ts = utc_now_iso()
        if event_type == "run.started":
            ev: BaseEvent = RunStartedEvent(seq=seq, ts=ts, **fields)
        elif event_type == "terminal.chunk":
            ev = TerminalChunkEvent(seq=seq, ts=ts, **fields)
        elif event_type == "process.exec":
            ev = ProcessExecEvent(seq=seq, ts=ts, **fields)
        elif event_type == "file.access":
            ev = FileAccessEvent(seq=seq, ts=ts, **fields)
        elif event_type == "network.request":
            ev = NetworkRequestEvent(seq=seq, ts=ts, **fields)
        elif event_type == "alert.raised":
            if "id" not in fields or not fields["id"]:
                fields["id"] = self.next_alert_id()
            ev = AlertRaisedEvent(seq=seq, ts=ts, **fields)
        elif event_type == "fs.diff":
            ev = FsDiffEvent(seq=seq, ts=ts, **fields)
        elif event_type == "analysis.complete":
            ev = AnalysisCompleteEvent(seq=seq, ts=ts, **fields)
        elif event_type == "run.finished":
            ev = RunFinishedEvent(seq=seq, ts=ts, **fields)
        elif event_type == "run.error":
            ev = RunErrorEvent(seq=seq, ts=ts, **fields)
        else:
            raise ValueError(f"Unknown event_type: {event_type}")
        return event_type, ev.to_dict()
