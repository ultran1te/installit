"""Scoped nftables anti-bypass egress guard for unprivileged sandbox runs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys


class NftablesGuard:
    """Blocks direct outbound network connections from the sandbox UID except loopback and DNS."""

    def __init__(
        self,
        target_uid: int,
        run_id: str,
        *,
        nft_bin: str | None = None,
    ) -> None:
        self.target_uid = int(target_uid)
        short_id = re.sub(r"[^a-zA-Z0-9]", "", run_id or "run")[-12:] or "run"
        self.table_name = f"installit_sb_{short_id}"
        self._nft_bin = nft_bin if nft_bin is not None else shutil.which("nft")
        self.active: bool = False

    def build_ruleset(self) -> str:
        """Build atomic nftables ruleset enforcing proxy-only egress for target_uid."""
        return (
            f"table inet {self.table_name} {{\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy accept;\n"
            f"        meta skuid != {self.target_uid} accept\n"
            '        oifname "lo" accept\n'
            "        udp dport 53 accept\n"
            "        tcp dport 53 accept\n"
            f"        meta skuid {self.target_uid} reject\n"
            "    }\n"
            "}\n"
        )

    def install(self) -> bool:
        """Install the scoped nftables table. Fails open gracefully if unsupported."""
        if not sys.platform.startswith("linux"):
            return False
        if os.geteuid() != 0 or self.target_uid < 0:
            return False
        if not self._nft_bin:
            return False

        ruleset = self.build_ruleset()
        try:
            proc = subprocess.run(
                [self._nft_bin, "-f", "-"],
                input=ruleset,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                self.active = True
                return True
        except (OSError, subprocess.SubprocessError):
            pass
        self.active = False
        return False

    def cleanup(self) -> None:
        """Remove the scoped nftables table if installed."""
        if not self.active or not self._nft_bin:
            self.active = False
            return
        try:
            subprocess.run(
                [self._nft_bin, "delete", "table", "inet", self.table_name],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        self.active = False
