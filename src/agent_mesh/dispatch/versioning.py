"""Runtime-version evidence without release-coupled compatibility allowlists."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agent_mesh.config import RuntimeProfile

from .runtime_registry import RuntimePreflightCheck


_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9][0-9]*)\."
    r"(?P<minor>0|[1-9][0-9]*)\."
    r"(?P<patch>0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class _SemanticVersion:
    release: tuple[int, int, int]
    prerelease: tuple[str, ...] | None


def runtime_version_check(profile: RuntimeProfile, observed_version: str) -> RuntimePreflightCheck:
    """Evaluate version evidence while leaving compatibility to contract probes."""

    observed = observed_version.strip()
    if not observed:
        return RuntimePreflightCheck("version", False, "runtime version unavailable")
    if observed in profile.blocked_versions:
        return RuntimePreflightCheck(
            "version",
            False,
            f"observed runtime {observed} is explicitly blocked",
            observed_value=observed,
        )
    if profile.version_policy == "exact":
        passed = observed == profile.version
        return RuntimePreflightCheck(
            "version",
            passed,
            (
                f"verified exact runtime {profile.version}"
                if passed
                else f"expected exact runtime {profile.version}; observed {observed}"
            ),
            observed_value=observed,
        )
    if profile.minimum_version:
        observed_semver = _semantic_version(observed)
        minimum_semver = _semantic_version(profile.minimum_version)
        if observed_semver is None or minimum_semver is None:
            return RuntimePreflightCheck(
                "version",
                False,
                "runtime version cannot be compared with the configured minimum",
                observed_value=observed,
            )
        if _compare_semver(observed_semver, minimum_semver) < 0:
            return RuntimePreflightCheck(
                "version",
                False,
                f"observed runtime {observed} is below minimum {profile.minimum_version}",
                observed_value=observed,
            )
    floor = f" at or above {profile.minimum_version}" if profile.minimum_version else ""
    return RuntimePreflightCheck(
        "version",
        True,
        f"observed runtime {observed}{floor}; compatibility is proven by contract probes",
        observed_value=observed,
    )


def _semantic_version(value: str) -> _SemanticVersion | None:
    match = _SEMVER_RE.fullmatch(value.strip())
    if match is None:
        return None
    prerelease = match.group("prerelease")
    return _SemanticVersion(
        release=(
            int(match.group("major")),
            int(match.group("minor")),
            int(match.group("patch")),
        ),
        prerelease=tuple(prerelease.split(".")) if prerelease else None,
    )


def _compare_semver(left: _SemanticVersion, right: _SemanticVersion) -> int:
    if left.release != right.release:
        return -1 if left.release < right.release else 1
    if left.prerelease is None or right.prerelease is None:
        if left.prerelease is right.prerelease:
            return 0
        return 1 if left.prerelease is None else -1
    for left_item, right_item in zip(left.prerelease, right.prerelease):
        if left_item == right_item:
            continue
        left_numeric = left_item.isdigit()
        right_numeric = right_item.isdigit()
        if left_numeric and right_numeric:
            return -1 if int(left_item) < int(right_item) else 1
        if left_numeric != right_numeric:
            return -1 if left_numeric else 1
        return -1 if left_item < right_item else 1
    if len(left.prerelease) == len(right.prerelease):
        return 0
    return -1 if len(left.prerelease) < len(right.prerelease) else 1
