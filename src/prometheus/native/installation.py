# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-facing installation advice; never install or elevate automatically."""

from __future__ import annotations

import platform
from dataclasses import dataclass

from prometheus.platform_runtime import os_family

KALI_PACKAGES = {
    "subfinder": "subfinder",
    "dnsx": "dnsx",
    "httpx": "httpx-toolkit",
    "katana": "katana",
    "gau": "gau",
    "wafw00f": "wafw00f",
}
UPSTREAM = {name: f"https://github.com/projectdiscovery/{name}" for name in KALI_PACKAGES}
UPSTREAM["wafw00f"] = "https://github.com/EnableSecurity/wafw00f"
UPSTREAM["gau"] = "https://github.com/lc/gau"


@dataclass(frozen=True)
class InstallationHint:
    tool: str
    command: tuple[str, ...]
    message: str
    source: str


def installation_hint(tool: str, *, family: str | None = None, distribution: dict | None = None) -> InstallationHint:
    """Use known Kali names without assuming all Debian derivatives package them."""
    if tool not in KALI_PACKAGES:
        raise ValueError("Unknown optional native tool")
    family = family or os_family()
    if family == "linux" and distribution is None:
        try:
            distribution = platform.freedesktop_os_release()
        except OSError:
            distribution = {}
    distribution = distribution or {}
    identifier = distribution.get("ID", "").lower()
    package = KALI_PACKAGES[tool]
    if family == "linux" and identifier == "kali":
        command = ("sudo", "apt", "install", package)
        return InstallationHint(
            tool,
            command,
            f"Please install the missing system tool: {' '.join(command)}. Then rerun native status.",
            f"https://www.kali.org/tools/{package}/",
        )
    if family == "linux" and (
        identifier in {"debian", "ubuntu"} or "debian" in distribution.get("ID_LIKE", "").split()
    ):
        return InstallationHint(
            tool,
            (),
            f"Check apt-cache show {package}. If your configured repositories provide it, "
            f"install with sudo apt install {package}; otherwise follow the official upstream instructions.",
            UPSTREAM[tool],
        )
    return InstallationHint(
        tool,
        (),
        "Please install this optional tool using its official instructions for your operating system, "
        "or configure an existing executable path. Other installed tools remain usable.",
        UPSTREAM[tool],
    )
