"""The names Windows reserves for devices: a file or folder with one of them as the part of its name before the first
dot (``con``, ``CON.txt``, ``com1.tar.gz``) opens the device, so a document that becomes a file name refuses them."""

from __future__ import annotations

__all__ = ["WINDOWS_DEVICE_NAMES", "is_windows_device_name"]

WINDOWS_DEVICE_NAMES = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{number}" for number in range(10)), *(f"lpt{number}" for number in range(10))}
)


def is_windows_device_name(name: str) -> bool:
    """Whether the file or directory name ``name`` is one Windows reserves for a device, in any case, with or without
    an extension."""
    return name.split(".", 1)[0].casefold() in WINDOWS_DEVICE_NAMES
