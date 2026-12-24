"""The Linux distributions whose operating-system packages a scanner's report can show it read.

Each scanner names the distribution it detected in its own words, and a scanner can name one it holds no data for, or
read one as another: Grype reads Mageia as Fedora through its ``ID_LIKE``, gives an empty name for openSUSE
Tumbleweed, and Trivy names no system for Arch Linux. So which distributions a scan can be trusted to have read is a
closed table, reviewed like the scanner pin: by the ``ID`` of the image's ``os-release`` file (as the package counts
document names it), the name Grype gives that distribution, the provider of Grype's database that holds its data, the
family Trivy gives it (or none when Trivy does not read its packages), and the package URL type of its own packages, so
a read of its operating-system packages counts at least one package of that type. A distribution outside the table is
never read with Grype until a reviewed change adds it. Every row was captured on the pinned releases.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = ["DISTRIBUTIONS", "Distribution"]


@dataclass(frozen=True)
class Distribution:
    """How the scanners name one distribution: Grype's name for it, the Grype database provider of its data, Trivy's
    family for it (None when Trivy does not read its packages), and the package URL type of its own packages."""

    grype_name: str
    grype_provider: str
    trivy_family: str | None
    package_url_type: str


# By the ``ID`` of ``os-release``. Captured on Trivy 0.76.2 and Grype 0.122.1 with Grype's database of schema v6.1.10:
# Alpine 3.8 to 3.24, Arch Linux, Debian 12, Ubuntu 26.04 and Wolfi (which the Chainguard images name as their own).
DISTRIBUTIONS: Mapping[str, Distribution] = MappingProxyType(
    {
        "alpine": Distribution(
            grype_name="alpine", grype_provider="alpine", trivy_family="alpine", package_url_type="apk"
        ),
        "arch": Distribution(grype_name="archlinux", grype_provider="arch", trivy_family=None, package_url_type="alpm"),
        "debian": Distribution(
            grype_name="debian", grype_provider="debian", trivy_family="debian", package_url_type="deb"
        ),
        "ubuntu": Distribution(
            grype_name="ubuntu", grype_provider="ubuntu", trivy_family="ubuntu", package_url_type="deb"
        ),
        "wolfi": Distribution(grype_name="wolfi", grype_provider="wolfi", trivy_family="wolfi", package_url_type="apk"),
    }
)
