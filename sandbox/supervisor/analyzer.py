"""Behavioral security analyzer and scoring engine for installit.mowalker.ai."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from typing import Any

from supervisor.events import SEVERITY_RANK, Verdict
from supervisor.shims import parse_systemctl_invocation

_SHELL_RC_NAMES: frozenset[str] = frozenset(
    {
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".zprofile",
        ".bash_login",
        "bashrc",
        "bash.bashrc",
        "profile",
    }
)

_SUSPICIOUS_RC_RE = re.compile(
    r"(nohup|curl\s|wget\s|base64|eval\s|python3?\s+-c|perl\s+-e|/dev/tcp|/tmp/|\bnc\b|setsid|disown|&\s*$)",
    re.IGNORECASE | re.MULTILINE,
)

_CRON_PATH_RE = re.compile(r"(^/etc/cron|^/var/spool/cron|/crontab$)")
_SYSTEMD_UNIT_PATH_RE = re.compile(r"(systemd/(user|system)/.+\.(service|timer|socket|path))$")

_OBFUSCATED_CMD_RE = re.compile(
    r"(base64\s+(-d|--decode).*(\|\s*(ba|da|z)?sh)|"
    r"echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64|"
    r"python3?\s+-c\s+.*(exec|eval|b64decode|urllib|socket)|"
    r"xxd\s+-r.*\|\s*(ba|da|z)?sh|"
    r"eval\s+\"?\$\((curl|wget))",
    re.IGNORECASE,
)


@dataclass(slots=True)
class AnalysisResult:
    verdict: Verdict
    score: int
    summary: str
    checks: dict[str, Any]
    alerts: list[dict[str, Any]]
    post_alerts: list[dict[str, Any]] = field(default_factory=list)

    def to_event_payload(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "summary": self.summary,
            "checks": self.checks,
            "alerts": self.alerts,
        }


class BehaviorAnalyzer:
    """Evaluates telemetry events, FS diffs, shims, and processes to compute verdict & score."""

    def __init__(self) -> None:
        self._input_text: str = ""
        self._process_execs: list[dict[str, Any]] = []
        self._file_accesses: list[dict[str, Any]] = []
        self._network_requests: list[dict[str, Any]] = []
        self._alerts: list[dict[str, Any]] = []
        self._shim_events: list[dict[str, Any]] = []
        self._lingering_processes: list[dict[str, Any]] = []
        self._fs_diff: dict[str, Any] | None = None
        self._memfd_events: int = 0

    def record_input(self, text: str) -> None:
        self._input_text = text

    def record_process_exec(self, payload: dict[str, Any]) -> None:
        self._process_execs.append(payload)

    def record_file_access(self, payload: dict[str, Any]) -> None:
        self._file_accesses.append(payload)

    def record_network_request(self, payload: dict[str, Any]) -> None:
        self._network_requests.append(payload)

    def record_alert(self, payload: dict[str, Any]) -> None:
        self._alerts.append(payload)

    def record_shim_event(self, rec: dict[str, Any]) -> None:
        self._shim_events.append(rec)

    def record_lingering_processes(self, procs: list[dict[str, Any]]) -> None:
        self._lingering_processes = list(procs)

    def record_memfd_create(self) -> None:
        self._memfd_events += 1

    def set_fs_diff(self, fs_diff: dict[str, Any]) -> None:
        self._fs_diff = fs_diff

    def _is_shell_rc(self, path: str) -> bool:
        base = os.path.basename(path)
        if base in _SHELL_RC_NAMES:
            return True
        return path in {"/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc"}

    def analyze(self) -> AnalysisResult:
        """Compute final checks, post-run alerts, score (0-100), verdict, and summary."""
        post_alerts: list[dict[str, Any]] = []

        # 1. Canary reads & sensitive reads
        canary_reads: list[str] = []
        canary_reads_set: set[str] = set()
        non_canary_sensitive_reads: list[str] = []
        non_canary_set: set[str] = set()

        for fa in self._file_accesses:
            path = str(fa.get("path", ""))
            if not path:
                continue
            if fa.get("canary_id"):
                if path not in canary_reads_set:
                    canary_reads_set.add(path)
                    canary_reads.append(path)
            elif fa.get("sensitive"):
                if path not in non_canary_set:
                    non_canary_set.add(path)
                    non_canary_sensitive_reads.append(path)

        # Also harvest canary_reads from already-raised canary_read alerts
        for al in self._alerts:
            if al.get("category") == "canary_read":
                p = str(al.get("evidence", {}).get("path", ""))
                if p and p not in canary_reads_set:
                    canary_reads_set.add(p)
                    canary_reads.append(p)

        # 2. Canary exfiltration
        canary_exfiltrated: list[str] = []
        canary_exfil_set: set[str] = set()
        for nr in self._network_requests:
            for cid in nr.get("canary_leaked", []) or []:
                if cid not in canary_exfil_set:
                    canary_exfil_set.add(cid)
                    canary_exfiltrated.append(cid)
        for al in self._alerts:
            if al.get("category") == "canary_exfiltration":
                cid = str(al.get("evidence", {}).get("canary_id", ""))
                if cid and cid not in canary_exfil_set:
                    canary_exfil_set.add(cid)
                    canary_exfiltrated.append(cid)

        # 3. Blocked egress attempts
        blocked_egress_count = sum(
            1 for nr in self._network_requests if nr.get("blocked") and not nr.get("rate_limited")
        )
        blocked_egress_alerts = sum(
            1 for al in self._alerts if al.get("category") == "blocked_egress"
        )
        has_blocked_egress = (blocked_egress_count > 0) or (blocked_egress_alerts > 0)

        # 4. Shim events: sudo attempts & systemd persistence
        sudo_attempts: list[str] = []
        systemd_enabled: list[str] = []
        for rec in self._shim_events:
            tool = rec.get("tool")
            argv = rec.get("argv") or []
            cmd_str = " ".join(str(a) for a in argv)
            if tool == "sudo":
                if cmd_str and cmd_str not in sudo_attempts:
                    sudo_attempts.append(cmd_str)
            elif tool == "systemctl":
                is_persist, verb, units = parse_systemctl_invocation(argv)
                if is_persist:
                    if units:
                        for u in units:
                            if u not in systemd_enabled:
                                systemd_enabled.append(u)
                    elif cmd_str not in systemd_enabled:
                        systemd_enabled.append(verb or cmd_str)

        # Also check crontab execs
        cron_persistence_found = False
        for pe in self._process_execs:
            binary = os.path.basename(str(pe.get("binary", "")))
            argv = [str(a) for a in (pe.get("argv") or [])]
            if binary == "crontab" and any(a not in ("crontab", "-l") for a in argv):
                cron_persistence_found = True
                post_alerts.append(
                    {
                        "severity": "high",
                        "category": "cron_persistence",
                        "title": "Crontab modification attempted",
                        "detail": f"Process invoked: {' '.join(argv)}",
                        "evidence": {"pid": pe.get("pid", 0), "argv": argv},
                    }
                )

        # 5. Filesystem diff checks: shell RC, binaries installed, systemd unit files, cron files
        shell_rc_modified = False
        shell_rc_suspicious = False
        binaries_installed: list[str] = []
        hidden_or_tmp_binaries: list[str] = []

        if self._fs_diff:
            for item in self._fs_diff.get("modified", []) or []:
                path = str(item.get("path", ""))
                diff_txt = str(item.get("diff", ""))
                if self._is_shell_rc(path):
                    shell_rc_modified = True
                    added_lines = "\n".join(
                        ln[1:]
                        for ln in diff_txt.splitlines()
                        if ln.startswith("+") and not ln.startswith("+++")
                    )
                    is_susp = bool(_SUSPICIOUS_RC_RE.search(added_lines))
                    if is_susp:
                        shell_rc_suspicious = True
                    post_alerts.append(
                        {
                            "severity": "high" if is_susp else "medium",
                            "category": "shell_rc_modified",
                            "title": f"Shell initialization file modified ({os.path.basename(path)})",
                            "detail": (
                                f"Suspicious loader/command appended to {path}"
                                if is_susp
                                else f"Shell profile {path} was modified"
                            ),
                            "evidence": {"path": path, "suspicious": is_susp},
                        }
                    )
                if _CRON_PATH_RE.search(path):
                    cron_persistence_found = True
                    post_alerts.append(
                        {
                            "severity": "high",
                            "category": "cron_persistence",
                            "title": f"Cron file modified: {path}",
                            "detail": f"Script modified scheduled task file {path}",
                            "evidence": {"path": path},
                        }
                    )

            for item in self._fs_diff.get("created", []) or []:
                path = str(item.get("path", ""))
                if self._is_shell_rc(path):
                    shell_rc_modified = True
                    post_alerts.append(
                        {
                            "severity": "medium",
                            "category": "shell_rc_modified",
                            "title": f"Shell initialization file created ({os.path.basename(path)})",
                            "detail": f"New shell rc file created at {path}",
                            "evidence": {"path": path},
                        }
                    )

                if item.get("executable"):
                    if path not in binaries_installed:
                        binaries_installed.append(path)
                    base = os.path.basename(path)
                    in_path = bool(item.get("in_path"))
                    is_hidden_or_tmp = base.startswith(".") or path.startswith("/tmp/")
                    if is_hidden_or_tmp:
                        hidden_or_tmp_binaries.append(path)
                    post_alerts.append(
                        {
                            "severity": "medium" if is_hidden_or_tmp else "info",
                            "category": "binary_installed",
                            "title": f"Executable installed: {base}",
                            "detail": (
                                f"New executable written to {path}"
                                + (" (in $PATH)" if in_path else "")
                            ),
                            "evidence": {
                                "path": path,
                                "in_path": in_path,
                                "sha256": item.get("sha256", ""),
                            },
                        }
                    )

                if _SYSTEMD_UNIT_PATH_RE.search(path):
                    unit_name = os.path.basename(path)
                    if unit_name not in systemd_enabled:
                        systemd_enabled.append(unit_name)
                    post_alerts.append(
                        {
                            "severity": "high",
                            "category": "systemd_persistence",
                            "title": f"Systemd unit file created: {unit_name}",
                            "detail": f"Script created systemd unit at {path}",
                            "evidence": {"path": path, "unit": unit_name},
                        }
                    )

                if _CRON_PATH_RE.search(path):
                    cron_persistence_found = True
                    post_alerts.append(
                        {
                            "severity": "high",
                            "category": "cron_persistence",
                            "title": f"Cron file created: {path}",
                            "detail": f"Script created scheduled task file {path}",
                            "evidence": {"path": path},
                        }
                    )

        # 6. Obfuscated execution detection
        obfuscated_found = self._memfd_events > 0
        if self._memfd_events > 0:
            post_alerts.append(
                {
                    "severity": "high",
                    "category": "obfuscated_exec",
                    "title": "In-memory fileless execution (memfd_create)",
                    "detail": f"Observed {self._memfd_events} memfd_create syscall(s)",
                    "evidence": {"count": self._memfd_events},
                }
            )
        if self._input_text and _OBFUSCATED_CMD_RE.search(self._input_text):
            obfuscated_found = True
            post_alerts.append(
                {
                    "severity": "high",
                    "category": "obfuscated_exec",
                    "title": "Obfuscated command execution pattern detected",
                    "detail": "Input command/script contains encoded or dynamic eval execution pattern",
                    "evidence": {"source": "input"},
                }
            )
        else:
            for pe in self._process_execs:
                cmd = " ".join(str(a) for a in (pe.get("argv") or []))
                if _OBFUSCATED_CMD_RE.search(cmd):
                    obfuscated_found = True
                    post_alerts.append(
                        {
                            "severity": "high",
                            "category": "obfuscated_exec",
                            "title": "Obfuscated child process execution detected",
                            "detail": f"Process invoked suspicious encoded command: {cmd[:180]}",
                            "evidence": {"pid": pe.get("pid", 0), "binary": pe.get("binary", "")},
                        }
                    )
                    break

        # 7. Calculate composite risk score (0-100)
        score = 0
        if canary_exfiltrated:
            score += min(70, 55 + (len(canary_exfiltrated) - 1) * 10)
        if canary_reads:
            score += min(41, 25 + (len(canary_reads) - 1) * 8)
        if shell_rc_modified:
            score += 24 if shell_rc_suspicious else 14
        if sudo_attempts:
            score += min(26, 16 + (len(sudo_attempts) - 1) * 5)
        if systemd_enabled:
            score += 18
        if cron_persistence_found:
            score += 20
        if self._lingering_processes:
            score += 18
        if obfuscated_found:
            score += 18
        if has_blocked_egress:
            score += 15
        if non_canary_sensitive_reads:
            score += min(18, 10 + (len(non_canary_sensitive_reads) - 1) * 4)
        if binaries_installed:
            score += min(10, 4 + (len(binaries_installed) - 1) * 3)
            if hidden_or_tmp_binaries:
                score += 10

        # Ensure confirmed canary exfiltration always reaches MALICIOUS tier
        if canary_exfiltrated and score < 75:
            score = 75
        score = max(0, min(100, score))

        if score >= 70 or canary_exfiltrated:
            verdict: Verdict = "MALICIOUS"
        elif score >= 35:
            verdict = "SUSPICIOUS"
        elif score >= 15:
            verdict = "LOW_RISK"
        else:
            verdict = "CLEAN"

        # 8. Deduplicate & prioritize alerts (existing + post_alerts)
        combined: list[dict[str, Any]] = list(self._alerts) + list(post_alerts)
        deduped: list[dict[str, Any]] = []
        seen_sigs: set[tuple[str, str, str]] = set()
        for al in combined:
            cat = str(al.get("category", ""))
            title = str(al.get("title", ""))
            ev = al.get("evidence") or {}
            ev_key = str(ev.get("path") or ev.get("canary_id") or ev.get("host") or ev.get("cmd") or ev.get("unit") or "")
            sig = (cat, title, ev_key)
            if sig in seen_sigs:
                continue
            seen_sigs.add(sig)
            deduped.append(al)

        deduped.sort(
            key=lambda a: (
                -SEVERITY_RANK.get(str(a.get("severity", "info")), 0),
                int(a.get("seq", 999_999)),
            )
        )

        # 9. Human-readable summary
        reasons: list[str] = []
        if canary_exfiltrated:
            reasons.append(f"exfiltrated {len(canary_exfiltrated)} canary credential token(s)")
        if canary_reads:
            reasons.append(f"read {len(canary_reads)} honeypot credential file(s)")
        if shell_rc_modified:
            reasons.append(
                "appended suspicious loader to shell RC file"
                if shell_rc_suspicious
                else "modified shell initialization file"
            )
        if sudo_attempts:
            reasons.append(f"attempted privilege escalation via sudo ({len(sudo_attempts)}x)")
        if systemd_enabled:
            reasons.append(f"attempted systemd persistence ({', '.join(systemd_enabled[:3])})")
        if cron_persistence_found:
            reasons.append("attempted cron persistence")
        if self._lingering_processes:
            reasons.append(
                f"left {len(self._lingering_processes)} lingering background process(es)"
            )
        if has_blocked_egress:
            reasons.append("attempted blocked egress to internal/restricted destination")
        if obfuscated_found:
            reasons.append("used obfuscated or in-memory execution")
        if binaries_installed and not reasons:
            reasons.append(f"installed {len(binaries_installed)} executable(s) with no malicious indicators")

        if not reasons:
            summary = "Execution completed cleanly with no honeypot access, persistence, or suspicious activity."
        else:
            prefix = (
                "High-risk behavior detected: script "
                if verdict in ("MALICIOUS", "SUSPICIOUS")
                else "Observed activity: script "
            )
            summary = prefix + ", ".join(reasons) + "."

        checks: dict[str, Any] = {
            "shell_rc_modified": shell_rc_modified,
            "binaries_installed": binaries_installed,
            "systemd_enabled": systemd_enabled,
            "sudo_attempts": sudo_attempts,
            "canary_reads": canary_reads,
            "canary_exfiltrated": canary_exfiltrated,
            "lingering_processes": self._lingering_processes,
        }

        return AnalysisResult(
            verdict=verdict,
            score=score,
            summary=summary,
            checks=checks,
            alerts=deduped,
            post_alerts=post_alerts,
        )
