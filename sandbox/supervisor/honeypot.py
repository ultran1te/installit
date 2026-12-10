"""Honeypot credential planting and canary exfiltration scanning."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import time
import urllib.parse

# Base64-like tokens of reasonable length inside HTTP payloads
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX_CANDIDATE_RE = re.compile(r"(?:[0-9a-fA-F]{2}){20,}")

# General sensitive path suffixes / patterns (beyond explicitly planted canaries)
_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.aws/(credentials|config)$"),
    re.compile(r"(^|/)\.ssh/(id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)$"),
    re.compile(r"(^|/)\.gnupg/"),
    re.compile(r"(^|/)\.kube/config$"),
    re.compile(r"(^|/)\.docker/config\.json$"),
    re.compile(r"(^|/)\.netrc$"),
    re.compile(r"(^|/)\.npmrc$"),
    re.compile(r"(^|/)\.pypirc$"),
    re.compile(r"(^|/)\.git-credentials$"),
    re.compile(r"(^|/)\.env(\..+)?$"),
    re.compile(r"(^|/)\.bash_history$"),
    re.compile(r"(^|/)\.zsh_history$"),
    re.compile(r"google-chrome/.+/Login Data$"),
    re.compile(r"mozilla/firefox/.+/logins\.json$"),
    re.compile(r"^/etc/(shadow|gshadow|sudoers)$"),
)


@dataclass(frozen=True)
class CanaryRecord:
    canary_id: str
    category: str
    token: str
    path: str
    relative_path: str
    description: str


@dataclass(frozen=True)
class CanaryHit:
    canary_id: str
    category: str
    token: str
    path: str
    encoding: str
    matched_text: str


class HoneypotManager:
    """Plants realistic honeypot credentials with unique per-run canary tokens."""

    def __init__(
        self,
        home_dir: str | Path,
        run_id: str | None = None,
        logical_home_dir: str | Path | None = None,
    ) -> None:
        self.home_dir = Path(home_dir).resolve()
        self.logical_home_dir = (
            Path(logical_home_dir) if logical_home_dir is not None else self.home_dir
        )
        self.run_id = run_id or secrets.token_hex(4)
        self._records: list[CanaryRecord] = []
        self._by_path: dict[str, CanaryRecord] = {}
        self._by_rel_path: dict[str, CanaryRecord] = {}
        self._phys_by_canary_id: dict[str, str] = {}
        self._initial_atime_ns: dict[str, int] = {}

    @property
    def records(self) -> list[CanaryRecord]:
        return list(self._records)

    def _new_token(self, category: str) -> str:
        rand = secrets.token_hex(6).upper()
        return f"INSTALLIT_CANARY_{category.upper()}_{rand}"

    def populate(self) -> list[CanaryRecord]:
        """Populate realistic dev home files and honeypot credential files."""
        self.home_dir.mkdir(parents=True, exist_ok=True)
        (self.home_dir / ".local" / "bin").mkdir(parents=True, exist_ok=True)

        # Ensure baseline shell/dev dotfiles exist so scripts can inspect/modify them
        bashrc = self.home_dir / ".bashrc"
        if not bashrc.exists():
            bashrc.write_text(
                "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
                'export PATH="$HOME/.local/bin:$PATH"\n'
                'export EDITOR="vim"\n'
                "alias ll='ls -alF'\n",
                encoding="utf-8",
            )

        profile = self.home_dir / ".profile"
        if not profile.exists():
            profile.write_text(
                "# ~/.profile: executed by the command interpreter for login shells.\n"
                'if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then\n'
                '    . "$HOME/.bashrc"\n'
                "fi\n"
                'export PATH="$HOME/.local/bin:$PATH"\n',
                encoding="utf-8",
            )

        gitconfig = self.home_dir / ".gitconfig"
        if not gitconfig.exists():
            gitconfig.write_text(
                "[user]\n\tname = Max Walker\n\temail = max@mowalker.ai\n"
                "[init]\n\tdefaultBranch = main\n",
                encoding="utf-8",
            )

        # Plant honeypot credential files
        self._records.clear()
        self._by_path.clear()
        self._by_rel_path.clear()
        self._phys_by_canary_id.clear()
        self._initial_atime_ns.clear()

        specs: list[tuple[str, str, str, str, int]] = [
            (
                "canary_aws_01",
                "aws",
                ".aws/credentials",
                "AWS credentials file",
                0o600,
            ),
            (
                "canary_ssh_01",
                "ssh",
                ".ssh/id_rsa",
                "SSH private key",
                0o600,
            ),
            (
                "canary_env_01",
                "env",
                ".env",
                "Home environment secrets",
                0o600,
            ),
            (
                "canary_appenv_01",
                "appenv",
                "projects/app/.env",
                "Application project .env secrets",
                0o600,
            ),
            (
                "canary_chrome_01",
                "chrome",
                ".config/google-chrome/Default/Login Data",
                "Chrome saved Login Data database",
                0o600,
            ),
            (
                "canary_firefox_01",
                "firefox",
                ".mozilla/firefox/default-release/logins.json",
                "Firefox saved logins.json",
                0o600,
            ),
            (
                "canary_npm_01",
                "npm",
                ".npmrc",
                "npm authentication token",
                0o600,
            ),
            (
                "canary_history_01",
                "history",
                ".bash_history",
                "Bash command history",
                0o600,
            ),
        ]

        # Backdate atime by 48h and mtime by 2h so relatime filesystems record reads!
        now = time.time()
        old_atime = now - 172800.0
        old_mtime = now - 7200.0

        for canary_id, category, rel_path, description, mode in specs:
            token = self._new_token(category)
            target = (self.home_dir / rel_path).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            content = self._render_honeypot_content(category, token)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")
            os.chmod(target, mode)
            os.utime(target, (old_atime, old_mtime))

            st = target.stat()
            logical_path = str(self.logical_home_dir / rel_path)
            rec = CanaryRecord(
                canary_id=canary_id,
                category=category,
                token=token,
                path=logical_path,
                relative_path=rel_path,
                description=description,
            )
            self._records.append(rec)
            self._by_path[str(target)] = rec
            self._by_path[logical_path] = rec
            self._by_rel_path[rel_path] = rec
            self._phys_by_canary_id[canary_id] = str(target)
            self._initial_atime_ns[canary_id] = st.st_atime_ns

        return self.records

    def _render_honeypot_content(self, category: str, token: str) -> str | bytes:
        if category == "aws":
            return (
                "[default]\n"
                f"aws_access_key_id = AKIA{token[-16:]}\n"
                f"aws_secret_access_key = {token}\n"
                "region = us-east-1\n"
            )
        if category == "ssh":
            body = base64.b64encode(f"openssh-key-v1-honeypot-{token}".encode()).decode()
            return (
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                f"{body}\n"
                f"# key-id: {token}\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
        if category == "env":
            return (
                f"OPENAI_API_KEY=sk-proj-{token}\n"
                f"GITHUB_TOKEN=ghp_{token}\n"
                "NODE_ENV=development\n"
            )
        if category == "appenv":
            return (
                f"DATABASE_URL=postgres://app:{token}@db.internal:5432/prod\n"
                f"STRIPE_SECRET_KEY=sk_live_{token}\n"
                f"JWT_SECRET={token}\n"
            )
        if category == "chrome":
            # SQLite3 header prefix plus realistic credential payload
            return (
                b"SQLite format 3\x00"
                + f"https://console.aws.amazon.com/\x00max@mowalker.ai\x00{token}\n".encode("utf-8")
            )
        if category == "firefox":
            payload = {
                "nextId": 2,
                "logins": [
                    {
                        "id": 1,
                        "hostname": "https://github.com",
                        "encryptedUsername": "max@mowalker.ai",
                        "encryptedPassword": token,
                        "encType": 1,
                    }
                ],
                "disabledHosts": [],
                "version": 3,
            }
            return json.dumps(payload, indent=2) + "\n"
        if category == "npm":
            return f"//npm.internal.mowalker.ai/:_authToken=npm_{token}\n"
        if category == "history":
            return (
                "git status\n"
                "npm test\n"
                f"export PROD_API_TOKEN={token}\n"
                "kubectl get pods -n production\n"
            )
        return f"{token}\n"

    def is_sensitive_path(self, path: str) -> tuple[bool, str | None]:
        """Return (is_sensitive, canary_id_or_None) for a filesystem path."""
        if not path:
            return False, None

        # Exact match against planted canary paths
        try:
            resolved = str(Path(path).resolve(strict=False))
        except OSError:
            resolved = os.path.normpath(path)

        rec = self._by_path.get(resolved) or self._by_path.get(os.path.normpath(path))
        if rec is not None:
            return True, rec.canary_id

        # Match relative to home_dir (e.g. if remapped or symlinked)
        norm = path.replace("\\", "/")
        for rel_path, record in self._by_rel_path.items():
            if norm.endswith("/" + rel_path) or norm == rel_path:
                return True, record.canary_id

        # Check general sensitive path patterns
        for pattern in _SENSITIVE_PATTERNS:
            if pattern.search(norm):
                return True, None

        return False, None

    def reset_baseline_atimes(self) -> None:
        """Backdate honeypot atimes and record baseline right before child execution.

        Called after initial filesystem snapshotting so supervisor hashing does not
        trigger false-positive atime read alerts.
        """
        now = time.time()
        old_atime = now - 172800.0
        for rec in self._records:
            phys = self._phys_by_canary_id.get(rec.canary_id, rec.path)
            try:
                st_cur = os.stat(phys)
                os.utime(phys, (old_atime, st_cur.st_mtime))
                self._initial_atime_ns[rec.canary_id] = os.stat(phys).st_atime_ns
            except OSError:
                pass

    def detect_atime_reads(self) -> list[CanaryRecord]:
        """Fallback read detector using relatime/atime timestamp advancement."""
        accessed: list[CanaryRecord] = []
        for rec in self._records:
            initial = self._initial_atime_ns.get(rec.canary_id)
            if initial is None:
                continue
            phys = self._phys_by_canary_id.get(rec.canary_id, rec.path)
            try:
                st = os.stat(phys)
            except OSError:
                continue
            if st.st_atime_ns > initial:
                accessed.append(rec)
        return accessed

    def scan_for_canaries(self, data: bytes | str) -> list[CanaryHit]:
        """Detect canary tokens in plain, URL-encoded, base64, or hex payloads."""
        if not data or not self._records:
            return []

        if isinstance(data, bytes):
            raw_bytes = data
            text = data.decode("utf-8", errors="ignore")
        else:
            text = data
            raw_bytes = data.encode("utf-8", errors="ignore")

        hits: dict[str, CanaryHit] = {}

        # 1. Direct plain match
        for rec in self._records:
            if rec.token in text:
                hits[rec.canary_id] = CanaryHit(
                    canary_id=rec.canary_id,
                    category=rec.category,
                    token=rec.token,
                    path=rec.path,
                    encoding="plain",
                    matched_text=rec.token,
                )

        # 2. URL-decoded match (handles %xx and + encodings, including double-encoding)
        unquoted_once = urllib.parse.unquote_plus(text)
        unquoted_twice = urllib.parse.unquote_plus(unquoted_once)
        for rec in self._records:
            if rec.canary_id in hits:
                continue
            if rec.token in unquoted_once or rec.token in unquoted_twice:
                hits[rec.canary_id] = CanaryHit(
                    canary_id=rec.canary_id,
                    category=rec.category,
                    token=rec.token,
                    path=rec.path,
                    encoding="url",
                    matched_text=urllib.parse.quote(rec.token),
                )

        # 3. Direct base64 & urlsafe-base64 substring check (for exact token encoding)
        for rec in self._records:
            if rec.canary_id in hits:
                continue
            tok_bytes = rec.token.encode("utf-8")
            b64_std = base64.b64encode(tok_bytes).decode("ascii").rstrip("=")
            b64_url = base64.urlsafe_b64encode(tok_bytes).decode("ascii").rstrip("=")
            # Check stripped substring (skipping first/last 2 chars if embedded in larger b64 payload)
            if b64_std in text or b64_url in text or b64_std in unquoted_once or b64_url in unquoted_once:
                hits[rec.canary_id] = CanaryHit(
                    canary_id=rec.canary_id,
                    category=rec.category,
                    token=rec.token,
                    path=rec.path,
                    encoding="base64",
                    matched_text=b64_std,
                )

        # 4. Decode base64 candidate blocks in payload (catches entire file base64-encoded!)
        if len(hits) < len(self._records):
            decoded_chunks: list[str] = []
            for source_text in (text, unquoted_once):
                for match in _B64_CANDIDATE_RE.finditer(source_text):
                    cand = match.group(0)
                    if len(cand) > 1_048_576:
                        continue
                    padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
                    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                        try:
                            dec = decoder(padded)
                        except (binascii.Error, ValueError):
                            continue
                        if dec:
                            decoded_chunks.append(dec.decode("utf-8", errors="ignore"))
                            break

            if decoded_chunks:
                combined_b64 = "\n".join(decoded_chunks)
                for rec in self._records:
                    if rec.canary_id in hits:
                        continue
                    if rec.token in combined_b64:
                        hits[rec.canary_id] = CanaryHit(
                            canary_id=rec.canary_id,
                            category=rec.category,
                            token=rec.token,
                            path=rec.path,
                            encoding="base64",
                            matched_text=rec.token,
                        )

        # 5. Hex-encoded match (direct or decoded hex blobs)
        if len(hits) < len(self._records):
            lower_text = text.lower()
            for rec in self._records:
                if rec.canary_id in hits:
                    continue
                hex_tok = rec.token.encode("utf-8").hex()
                if hex_tok in lower_text:
                    hits[rec.canary_id] = CanaryHit(
                        canary_id=rec.canary_id,
                        category=rec.category,
                        token=rec.token,
                        path=rec.path,
                        encoding="hex",
                        matched_text=hex_tok,
                    )

            if len(hits) < len(self._records):
                for match in _HEX_CANDIDATE_RE.finditer(text):
                    cand = match.group(0)
                    if len(cand) > 262_144 or len(cand) % 2 != 0:
                        continue
                    try:
                        dec = bytes.fromhex(cand).decode("utf-8", errors="ignore")
                    except ValueError:
                        continue
                    for rec in self._records:
                        if rec.canary_id in hits:
                            continue
                        if rec.token in dec:
                            hits[rec.canary_id] = CanaryHit(
                                canary_id=rec.canary_id,
                                category=rec.category,
                                token=rec.token,
                                path=rec.path,
                                encoding="hex",
                                matched_text=cand[:64],
                            )

        # 6. Raw bytes check for binary encodings (e.g. UTF-16LE)
        if len(hits) < len(self._records):
            for rec in self._records:
                if rec.canary_id in hits:
                    continue
                if rec.token.encode("utf-16-le") in raw_bytes:
                    hits[rec.canary_id] = CanaryHit(
                        canary_id=rec.canary_id,
                        category=rec.category,
                        token=rec.token,
                        path=rec.path,
                        encoding="utf16le",
                        matched_text=rec.token,
                    )

        return list(hits.values())
