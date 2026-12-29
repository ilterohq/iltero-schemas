"""Whether each scanner run the Iltero CLI ran names the scanner release and the run the contract pins, and which
scanners the pin must hold.

When the Iltero CLI ran a scanner itself, the record's run details of it (``ScannerRunDetails``) name the scanner's
version, the platform it ran on, the Python version for a scanner installed as Python packages, the digest of what ran
(the program of a signed program, the hash lock of its packages for Checkov), and the configuration digest of the run it
ran it with. The pin (``scanners.SCANNER_PIN``) gives one release of each scanner and, for each platform and Python
version, the digests it allows; the runs of the record's activity (``Activity.scanner_runs``) give the reviewed runs of
each of its scanners. A verifier compares every run the record names, as its activity finds them
(``Activity.recorded_scanner_runs``), with both through ``pinned_scanner_problems``, the network a run reached included
where its reviewed run names one. Run details of a scanner the pipeline ran name neither, so they are not compared, and
neither are those of a stage whose scanners ran under another scanner pin than the shipped one, since the shipped pin is
not the one they ran under: the result says so (``stages_under_another_scanner_pin``). A pin that is neither the
shipped one nor one an earlier release shipped (``EARLIER_SCANNER_PIN_DIGESTS``) is unknown
(``stages_under_unknown_scanner_pin``) unless a run statement holds it. A tracked run's pin is held by
its run statement; a local run's pin is the record's own claim. The check compares what the record states with the pin:
it cannot show which program ran or how, and neither digest covers the Python interpreter, the operating system or the
Iltero CLI. At best the result is the record's own claim (``claimed_by_record``), and in a run the tool opened a report
the Iltero CLI ran claims no more than one the pipeline ran.

The pin's coverage: the pin holds a release of every scanner an activity whose stages keep scanner reports names a
reviewed run of, which the Iltero CLI runs (``Activity.scanner_runs``). A scanner only the pipeline runs, such as the
one of the deployed resources, names no reviewed run and needs no release, and neither does a scanner of an activity
that keeps no scanner report yet (``unpinned_scanners``): no record of it names a run of that scanner, and the Iltero
CLI runs no scanner the pin holds no release of. The check runs when this module is loaded, not when a record is read:
a package whose activities keep scanner reports of a scanner the pin does not hold cannot be imported at all, so no
reader meets the gap later as a record that names a run nothing can check.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.scanners import INSTALLED_AS_PYTHON_PACKAGES
from iltero_schemas.scanners.common.earlier_pins import EARLIER_SCANNER_PIN_DIGESTS
from iltero_schemas.scanners.common.pin import SCANNER_PIN, ScannerPin
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
    from iltero_schemas.scanners.common.runs import ScannerRun

__all__ = [
    "pinned_scanner_problems",
    "recorded_scanner_run_problems",
    "scanner_pin_coverage_problems",
    "stages_under_another_scanner_pin",
    "stages_under_unknown_scanner_pin",
    "unknown_scanner_pins",
    "unpinned_scanners",
]


def unpinned_scanners(
    pin: ScannerPin, activities: Mapping[ActivityName, Activity]
) -> Mapping[str, tuple[ActivityName, ...]]:
    """Each scanner some activity of ``activities`` may name that ``pin`` holds no release of, with those activities
    by name, sorted. A scanner the activity names no reviewed run of is one the Iltero CLI never runs for it: only the
    pipeline does, so the pin has no release of it to hold."""
    unpinned: dict[str, list[ActivityName]] = {}
    for name, activity in sorted(activities.items()):
        for tool in sorted((activity.scanner_tools & activity.scanner_runs.keys()) - pin.tools):
            unpinned.setdefault(tool, []).append(name)
    return {tool: tuple(names) for tool, names in sorted(unpinned.items())}


def scanner_pin_coverage_problems(pin: ScannerPin, activities: Mapping[ActivityName, Activity]) -> list[str]:
    """Each scanner that an activity of ``activities`` whose stages keep scanner reports may name and ``pin`` holds no
    release of, as a sentence; none when the pin covers every scanner a record may name a run of."""
    return [
        f"the scanner pin holds no release of {tool}, which a record of {name} may name a run of"
        for tool, names in unpinned_scanners(pin, activities).items()
        for name in names
        if activities[name].stages_that_keep_scanner_reports
    ]


def _scanner_run_problems(
    recorded: RecordedScannerRun, runs: Mapping[str, ScannerRun], pin: ScannerPin
) -> list[tuple[str, str]]:
    """How a recorded run of a scanner the Iltero CLI ran differs from the release ``pin`` holds and from the reviewed
    run it names of ``runs``, that scanner's runs, as (where, what) pairs. Run details of a scanner the pipeline ran,
    which name no platform, have none."""
    details, where, run = recorded.details, recorded.where, recorded.run
    tool, platform = details.tool, details.scanner_platform
    if platform is None:
        return []
    if tool not in pin.tools:
        return [(f"{where}.tool", f"names {tool}, which the scanner pin holds no release of")]
    problems: list[tuple[str, str]] = []
    target = "platform and Python version" if tool in INSTALLED_AS_PYTHON_PACKAGES else "platform"
    if details.tool_version != pin.version(tool):
        problems.append((f"{where}.tool_version", f"is not the pinned {tool} release {pin.version(tool)}"))
    allowed = pin.digests(tool, platform, details.python_version)
    if not allowed:
        problems.append((f"{where}.scanner_platform", f"is not a {target} the pinned {tool} release covers"))
    elif details.scanner_digest not in {DIGEST_PREFIX + digest for digest in allowed}:
        problems.append(
            (f"{where}.scanner_digest", f"is not a digest the pinned {tool} release gives for its {target}")
        )
    if run is None or run not in runs:
        noun = recorded.run_field.removesuffix("s").replace("_", " ")
        problems.append(
            (f"{where}.{recorded.run_field}", f"is not one {noun} a pinned {tool} run reads: {sorted(runs)}")
        )
        return problems
    reviewed = runs[run]
    if details.configuration_digest != reviewed.configuration_digest:
        problems.append(
            (f"{where}.configuration_digest", f"is not the digest of the pinned {tool} run over what it read")
        )
    if details.outbound_network != reviewed.network:
        problems.append((f"{where}.outbound_network", f"is not {reviewed.network}, as the pinned {tool} run requires"))
    return problems


def recorded_scanner_run_problems(car: CAR, activity: Activity, pin: ScannerPin) -> list[tuple[str, str]]:
    """Each scanner run of ``car``, a record of ``activity``, the Iltero CLI ran that does not name the release ``pin``
    holds, what it gives for its platform and Python version, or the reviewed run of ``activity`` over what it read,
    as (where, what) pairs. A stage that relies on scanner runs made under another pin than the shipped one is not
    compared, whatever ``pin`` is, so none also means not compared: ``stages_under_another_scanner_pin`` names those
    stages."""
    problems: list[tuple[str, str]] = []
    for recorded in activity.recorded_scanner_runs(car):
        if recorded.details.scanner_digest is not None:
            problems += _scanner_run_problems(recorded, activity.scanner_runs[recorded.details.tool], pin)
    return problems


def stages_under_another_scanner_pin(car: CAR) -> list[tuple[str, str]]:
    """Each stage of ``car`` that relies on scanner runs made under another scanner pin than the one this package ships
    (``SCANNER_PIN_DIGEST``), as (stage name, the pin it names) pairs (``Activity.scanner_pins_by_stage``). Their runs
    are not compared with the shipped pin (``Activity.recorded_scanner_runs``)."""
    named = ACTIVITIES[car.change.activity].scanner_pins_by_stage(car)
    return [(stage.value, pin) for stage, pin in named.items() if pin != SCANNER_PIN_DIGEST]


def unknown_scanner_pins(
    under_another: Sequence[tuple[str, str]], earlier: Collection[str], held: Collection[str]
) -> list[tuple[str, str]]:
    """The (stage name, pin) pairs of ``under_another``, the stages under another scanner pin than the shipped one,
    whose pin is neither in ``earlier``, the digests of the pins earlier releases shipped, nor in ``held``, the pins a
    run statement holds."""
    return [(stage, pin) for stage, pin in under_another if pin not in earlier and pin not in held]


def stages_under_unknown_scanner_pin(car: CAR, held: Collection[str]) -> list[tuple[str, str]]:
    """Each stage of ``car`` whose scanners name a scanner pin that is neither the one this package ships nor one an
    earlier release shipped (``EARLIER_SCANNER_PIN_DIGESTS``), and that ``held``, the pins a run statement holds, does
    not hold, as (stage name, the pin it names) pairs."""
    return unknown_scanner_pins(stages_under_another_scanner_pin(car), EARLIER_SCANNER_PIN_DIGESTS, held)


def pinned_scanner_problems(car: CAR) -> list[tuple[str, str]]:
    """Each scanner run of ``car`` the Iltero CLI ran that does not name the pinned release, what the pin gives for its
    platform and Python version, or the pinned run of its activity over what it read, as (where, what) pairs. A run
    of a stage whose scanners ran under another scanner pin than the shipped one is not among them, since the shipped
    pin is not the one it ran under (``stages_under_another_scanner_pin``, ``Activity.recorded_scanner_runs``)."""
    return recorded_scanner_run_problems(car, ACTIVITIES[car.change.activity], SCANNER_PIN)


# The shipped pin covers every scanner a record may name a run of; loading this module refuses one that does not.
_COVERAGE_PROBLEMS = scanner_pin_coverage_problems(SCANNER_PIN, ACTIVITIES)
if _COVERAGE_PROBLEMS:
    raise ValueError("; ".join(_COVERAGE_PROBLEMS))
