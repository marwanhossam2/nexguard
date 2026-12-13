"""Shared safety checks for scanner adapters."""

import re


class ScanExecutionError(RuntimeError):
    """Raised when an authorized scan cannot be executed."""


# Hostnames, IPv4/IPv6 addresses, ranges and CIDR notation only. No shell
# metacharacters are accepted, and every adapter passes arguments as a list
# without a shell.
SCAN_TARGET_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]+$")
MAX_TARGET_LENGTH = 255


def validate_scan_target(target: str) -> None:
    """Reject empty, oversized, or unsafe scan target strings."""
    if (
        not target
        or len(target) > MAX_TARGET_LENGTH
        or not SCAN_TARGET_PATTERN.fullmatch(target)
    ):
        raise ScanExecutionError("Scan target contains unsupported characters")
