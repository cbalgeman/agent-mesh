"""Machine-local human contact availability under D027.

This module deliberately separates the pure schedule evaluator from the bounded
machine-local reader.  Stage 1 contains no calendar fetcher, credential store,
notification transport, or canonical event writer.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tomllib
from datetime import date, datetime, time as wall_time, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from agent_mesh.core.hashing import canonical_json

HUMAN_CONTACT_PROFILE_SCHEMA = "agent-mesh.human-availability-profile.v1"
HUMAN_CONTACT_BINDINGS_SCHEMA = "agent-mesh.human-availability-bindings.v1"
HUMAN_CONTACT_OVERRIDE_SCHEMA = "agent-mesh.human-availability-override.v1"
HUMAN_CONTACT_STATUS_SCHEMA = "agent-mesh.human-contact-status.v1"
HUMAN_CONTACT_POLICY_DOMAIN = b"agent-mesh.human-contact-policy.v1"
HUMAN_CONTACT_CONTEXT_DOMAIN = b"agent-mesh.human-contact-context.v1"
HUMAN_NOTIFICATION_KEY_DOMAIN = b"agent-mesh.human-notification-key.v1"

PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SHA256_REVISION_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HUMAN_ACTION_ID_RE = re.compile(r"^HAC-[0-9A-Z]{26}$")
ZONE_ABBREVIATION_RE = re.compile(r"^[A-Z]{2,5}$")
STORE_ID_RE = re.compile(r"^store_[0-9A-Z]{26}$")

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
CALENDAR_FRESHNESS = {"current", "stale", "degraded", "failed", "none"}
STATUS_VALUES = {"available", "away", "unknown"}
BASIS_VALUES = {"override", "calendar", "schedule", "none"}
MAX_CONTEXT_LINE_BYTES = 160
MAX_PROFILE_BYTES = 64 * 1024
MAX_BINDINGS_BYTES = 128 * 1024
MAX_OVERRIDE_BYTES = 16 * 1024
MAX_WINDOWS_PER_DAY = 8
MAX_EXCEPTIONS = 366
MAX_HORIZON_DAYS = 14
MAX_OVERRIDE_DURATION = timedelta(days=7)
EMPTY_HUMAN_CONTACT_PROFILE_REVISION = "sha256:" + ("0" * 64)


class HumanContactError(ValueError):
    """Closed, non-secret-bearing D027 validation error."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _reject_unknown_keys(
    value: Mapping[str, Any], allowed: set[str], *, field: str
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"{field} contains unknown field(s): {', '.join(unknown)}",
        )


def _parse_iso_datetime(value: Any, *, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", f"{field} must be an ISO timestamp"
        )
    raw = value.strip()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", f"{field} must be an ISO timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", f"{field} must include an offset"
        )
    return parsed


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_clock(value: Any, *, field: str) -> tuple[int, int]:
    if not isinstance(value, str) or not re.fullmatch(r"[0-2][0-9]:[0-5][0-9]", value):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", f"{field} must use HH:MM"
        )
    hour, minute = (int(part) for part in value.split(":"))
    if hour > 23:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", f"{field} must use a valid wall-clock time"
        )
    return hour, minute


def _normalize_windows(value: Any, *, field: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_WINDOWS_PER_DAY:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"{field} must contain at most {MAX_WINDOWS_PER_DAY} windows",
        )
    normalized: list[tuple[int, int, str]] = []
    for index, raw in enumerate(value):
        if not isinstance(raw, str) or raw.count("-") != 1:
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID",
                f"{field}[{index}] must use HH:MM-HH:MM",
            )
        start_raw, end_raw = raw.split("-", 1)
        start_hour, start_minute = _parse_clock(
            start_raw, field=f"{field}[{index}].start"
        )
        end_hour, end_minute = _parse_clock(end_raw, field=f"{field}[{index}].end")
        start = start_hour * 60 + start_minute
        end = end_hour * 60 + end_minute
        if end <= start:
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID",
                f"{field}[{index}] end must be after start",
            )
        normalized.append((start, end, f"{start_raw}-{end_raw}"))
    normalized.sort(key=lambda item: (item[0], item[1]))
    for previous, current in zip(normalized, normalized[1:], strict=False):
        if current[0] < previous[1]:
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID", f"{field} windows must not overlap"
            )
    return [item[2] for item in normalized]


def _profile_revision_material(profile: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema": profile["schema"],
        "profile_id": profile["profile_id"],
        "timezone": profile["timezone"],
        "schedule": profile["schedule"],
        "exceptions": profile["exceptions"],
        "breakthrough": profile["breakthrough"],
        "calendar_sources": profile["calendar_sources"],
    }


def human_contact_profile_revision(profile: Mapping[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(HUMAN_CONTACT_PROFILE_SCHEMA.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(canonical_json(_profile_revision_material(profile)))
    return "sha256:" + digest.hexdigest()


def normalize_human_contact_profile(value: Any) -> dict[str, Any]:
    """Validate a complete stage-1 profile and bind its content revision."""

    if not isinstance(value, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "profile must be a TOML table"
        )
    _reject_unknown_keys(
        value,
        {
            "schema",
            "profile_id",
            "timezone",
            "revision",
            "schedule",
            "exceptions",
            "breakthrough",
            "calendar_sources",
        },
        field="profile",
    )
    if value.get("schema") != HUMAN_CONTACT_PROFILE_SCHEMA:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"profile schema must be {HUMAN_CONTACT_PROFILE_SCHEMA}",
        )
    profile_id = str(value.get("profile_id") or "")
    if not PROFILE_ID_RE.fullmatch(profile_id):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "profile_id is invalid"
        )
    timezone_name = str(value.get("timezone") or "")
    try:
        ZoneInfo(timezone_name)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "timezone must be an available IANA zone"
        ) from exc

    raw_schedule = value.get("schedule", {})
    if not isinstance(raw_schedule, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "schedule must be a table"
        )
    _reject_unknown_keys(raw_schedule, set(WEEKDAYS), field="schedule")
    schedule = {
        day: _normalize_windows(raw_schedule.get(day, []), field=f"schedule.{day}")
        for day in WEEKDAYS
    }

    raw_exceptions = value.get("exceptions", [])
    if not isinstance(raw_exceptions, list) or len(raw_exceptions) > MAX_EXCEPTIONS:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"exceptions must contain at most {MAX_EXCEPTIONS} dates",
        )
    exceptions: list[dict[str, Any]] = []
    seen_dates: set[str] = set()
    for index, raw_exception in enumerate(raw_exceptions):
        if not isinstance(raw_exception, Mapping):
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID",
                f"exceptions[{index}] must be a table",
            )
        _reject_unknown_keys(
            raw_exception, {"date", "windows"}, field=f"exceptions[{index}]"
        )
        raw_date = str(raw_exception.get("date") or "")
        try:
            parsed_date = date.fromisoformat(raw_date)
        except ValueError as exc:
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID",
                f"exceptions[{index}].date must use YYYY-MM-DD",
            ) from exc
        normalized_date = parsed_date.isoformat()
        if normalized_date in seen_dates:
            raise HumanContactError(
                "HUMAN_CONTACT_CONFIG_INVALID", "exception dates must be unique"
            )
        seen_dates.add(normalized_date)
        exceptions.append(
            {
                "date": normalized_date,
                "windows": _normalize_windows(
                    raw_exception.get("windows", []),
                    field=f"exceptions[{index}].windows",
                ),
            }
        )
    exceptions.sort(key=lambda item: item["date"])

    raw_breakthrough = value.get("breakthrough", {})
    if not isinstance(raw_breakthrough, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "breakthrough must be a table"
        )
    _reject_unknown_keys(
        raw_breakthrough, {"enabled", "attention_codes"}, field="breakthrough"
    )
    breakthrough_enabled = raw_breakthrough.get("enabled", False)
    if not isinstance(breakthrough_enabled, bool):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "breakthrough.enabled must be boolean"
        )
    raw_codes = raw_breakthrough.get("attention_codes", ["A0"] if breakthrough_enabled else [])
    if not isinstance(raw_codes, list) or any(not isinstance(item, str) for item in raw_codes):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            "breakthrough.attention_codes must be a string array",
        )
    codes = sorted(set(raw_codes))
    if codes not in ([], ["A0"]) or (breakthrough_enabled and codes != ["A0"]):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "only A0 breakthrough is permitted"
        )

    raw_calendar_sources = value.get("calendar_sources", [])
    if not isinstance(raw_calendar_sources, list) or raw_calendar_sources:
        raise HumanContactError(
            "HUMAN_CONTACT_STAGE2_NOT_AUTHORIZED",
            "stage-1 profiles cannot contain calendar sources",
        )

    normalized: dict[str, Any] = {
        "schema": HUMAN_CONTACT_PROFILE_SCHEMA,
        "profile_id": profile_id,
        "timezone": timezone_name,
        "schedule": schedule,
        "exceptions": exceptions,
        "breakthrough": {
            "enabled": breakthrough_enabled,
            "attention_codes": codes,
        },
        "calendar_sources": [],
    }
    revision = human_contact_profile_revision(normalized)
    supplied_revision = str(value.get("revision") or "")
    if supplied_revision and supplied_revision != revision:
        raise HumanContactError(
            "HUMAN_CONTACT_PROFILE_REVISION_MISMATCH", "profile revision is stale"
        )
    normalized["revision"] = revision
    return normalized


def normalize_human_contact_binding(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding must be a TOML table"
        )
    _reject_unknown_keys(
        value,
        {"store_id", "participant", "profile_id", "profile_revision", "bound_by"},
        field="binding",
    )
    store_id = str(value.get("store_id") or "")
    participant = str(value.get("participant") or "")
    profile_id = str(value.get("profile_id") or "")
    profile_revision = str(value.get("profile_revision") or "")
    if not STORE_ID_RE.fullmatch(store_id):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding store_id is invalid"
        )
    if not participant or len(participant.encode("utf-8")) > 128:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding participant is invalid"
        )
    if not PROFILE_ID_RE.fullmatch(profile_id):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding profile_id is invalid"
        )
    if not SHA256_REVISION_RE.fullmatch(profile_revision):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding profile_revision is invalid"
        )
    if value.get("bound_by") != "direct-human":
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "binding must be direct-human"
        )
    return {
        "store_id": store_id,
        "participant": participant,
        "profile_id": profile_id,
        "profile_revision": profile_revision,
        "bound_by": "direct-human",
    }


def normalize_human_contact_bindings(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "bindings must be a TOML table"
        )
    _reject_unknown_keys(value, {"schema", "binding"}, field="bindings")
    if value.get("schema") != HUMAN_CONTACT_BINDINGS_SCHEMA:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"bindings schema must be {HUMAN_CONTACT_BINDINGS_SCHEMA}",
        )
    raw_bindings = value.get("binding", [])
    if not isinstance(raw_bindings, list) or len(raw_bindings) > 512:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "bindings must contain at most 512 items"
        )
    bindings = [normalize_human_contact_binding(item) for item in raw_bindings]
    keys = [(item["store_id"], item["participant"]) for item in bindings]
    if len(keys) != len(set(keys)):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "bindings must be unique per store participant"
        )
    return sorted(
        bindings,
        key=lambda item: (item["store_id"].encode(), item["participant"].encode()),
    )


def render_human_contact_profile_toml(value: Any) -> bytes:
    """Render one normalized profile in the documented machine-local format."""

    profile = normalize_human_contact_profile(value)
    lines = [
        f"schema = {canonical_json(profile['schema']).decode()}",
        f"profile_id = {canonical_json(profile['profile_id']).decode()}",
        f"timezone = {canonical_json(profile['timezone']).decode()}",
        f"revision = {canonical_json(profile['revision']).decode()}",
        "calendar_sources = []",
        "",
        "[schedule]",
    ]
    for day in WEEKDAYS:
        windows = ", ".join(canonical_json(item).decode() for item in profile["schedule"][day])
        lines.append(f"{day} = [{windows}]")
    for exception in profile["exceptions"]:
        windows = ", ".join(
            canonical_json(item).decode() for item in exception["windows"]
        )
        lines.extend(
            [
                "",
                "[[exceptions]]",
                f"date = {canonical_json(exception['date']).decode()}",
                f"windows = [{windows}]",
            ]
        )
    codes = ", ".join(
        canonical_json(item).decode() for item in profile["breakthrough"]["attention_codes"]
    )
    lines.extend(
        [
            "",
            "[breakthrough]",
            f"enabled = {str(bool(profile['breakthrough']['enabled'])).lower()}",
            f"attention_codes = [{codes}]",
            "",
        ]
    )
    payload = "\n".join(lines).encode("utf-8")
    if len(payload) > MAX_PROFILE_BYTES:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "rendered profile exceeds its byte bound"
        )
    return payload


def render_human_contact_bindings_toml(values: Sequence[Mapping[str, Any]]) -> bytes:
    bindings = [normalize_human_contact_binding(item) for item in values]
    keys = [(item["store_id"], item["participant"]) for item in bindings]
    if len(keys) != len(set(keys)):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "bindings must be unique per store participant"
        )
    bindings.sort(
        key=lambda item: (item["store_id"].encode(), item["participant"].encode())
    )
    lines = [f"schema = {canonical_json(HUMAN_CONTACT_BINDINGS_SCHEMA).decode()}"]
    for binding in bindings:
        lines.extend(
            [
                "",
                "[[binding]]",
                f"store_id = {canonical_json(binding['store_id']).decode()}",
                f"participant = {canonical_json(binding['participant']).decode()}",
                f"profile_id = {canonical_json(binding['profile_id']).decode()}",
                f"profile_revision = {canonical_json(binding['profile_revision']).decode()}",
                'bound_by = "direct-human"',
            ]
        )
    lines.append("")
    payload = "\n".join(lines).encode("utf-8")
    if len(payload) > MAX_BINDINGS_BYTES:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "rendered bindings exceed their byte bound"
        )
    return payload


def render_human_contact_override_toml(value: Any) -> bytes:
    override = normalize_human_contact_override(value)
    lines = [
        f"schema = {canonical_json(override['schema']).decode()}",
        f"profile_id = {canonical_json(override['profile_id']).decode()}",
        f"status = {canonical_json(override['status']).decode()}",
        f"starts_at = {canonical_json(override['starts_at']).decode()}",
        f"expires_at = {canonical_json(override['expires_at']).decode()}",
        'set_by = "direct-human"',
        "",
    ]
    payload = "\n".join(lines).encode("utf-8")
    if len(payload) > MAX_OVERRIDE_BYTES:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "rendered override exceeds its byte bound"
        )
    return payload


def human_contact_binding_revision(binding: Mapping[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(b"agent-mesh.human-contact-binding.v1\x00")
    digest.update(canonical_json(dict(binding)))
    return "sha256:" + digest.hexdigest()


def normalize_human_contact_override(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "override must be a TOML table"
        )
    _reject_unknown_keys(
        value,
        {"schema", "profile_id", "status", "starts_at", "expires_at", "set_by"},
        field="override",
    )
    if value.get("schema") != HUMAN_CONTACT_OVERRIDE_SCHEMA:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            f"override schema must be {HUMAN_CONTACT_OVERRIDE_SCHEMA}",
        )
    profile_id = str(value.get("profile_id") or "")
    status_value = str(value.get("status") or "")
    if not PROFILE_ID_RE.fullmatch(profile_id):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "override profile_id is invalid"
        )
    if status_value not in {"available", "away"}:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "override status must be available or away"
        )
    starts_at = _parse_iso_datetime(value.get("starts_at"), field="override.starts_at")
    expires_at = _parse_iso_datetime(value.get("expires_at"), field="override.expires_at")
    duration = expires_at.astimezone(timezone.utc) - starts_at.astimezone(timezone.utc)
    if duration <= timedelta(0) or duration > MAX_OVERRIDE_DURATION:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID",
            "override expiry must be after its start and no more than 7 days later",
        )
    if value.get("set_by") != "direct-human":
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "override must be direct-human"
        )
    return {
        "schema": HUMAN_CONTACT_OVERRIDE_SCHEMA,
        "profile_id": profile_id,
        "status": status_value,
        "starts_at": _iso_utc(starts_at),
        "expires_at": _iso_utc(expires_at),
        "set_by": "direct-human",
    }


def _resolve_local(local_value: datetime, zone: ZoneInfo, *, end: bool) -> datetime:
    """Resolve one local wall time using the D027 gap/fold rules."""

    def candidates(candidate: datetime) -> list[datetime]:
        resolved: list[datetime] = []
        seen_offsets: set[timedelta | None] = set()
        for fold in (0, 1):
            aware = candidate.replace(tzinfo=zone, fold=fold)
            round_trip = aware.astimezone(timezone.utc).astimezone(zone)
            if round_trip.replace(tzinfo=None) != candidate:
                continue
            offset = aware.utcoffset()
            if offset not in seen_offsets:
                seen_offsets.add(offset)
                resolved.append(aware)
        return resolved

    probe = local_value
    for _ in range(181):
        valid = candidates(probe)
        if valid:
            if len(valid) == 1:
                return valid[0]
            return valid[-1] if end else valid[0]
        probe += timedelta(minutes=1)
    raise HumanContactError(
        "HUMAN_CONTACT_TIME_UNAVAILABLE", "local wall time could not be resolved"
    )


def _windows_for_date(profile: Mapping[str, Any], local_date: date) -> list[str]:
    exceptions = {
        str(item["date"]): list(item["windows"])
        for item in profile.get("exceptions", [])
    }
    key = local_date.isoformat()
    if key in exceptions:
        return exceptions[key]
    return list(profile["schedule"][WEEKDAYS[local_date.weekday()]])


def _schedule_intervals(
    profile: Mapping[str, Any], *, at: datetime
) -> list[tuple[datetime, datetime]]:
    zone = ZoneInfo(str(profile["timezone"]))
    local_at = at.astimezone(zone)
    intervals: list[tuple[datetime, datetime]] = []
    for day_offset in range(MAX_HORIZON_DAYS + 1):
        local_date = local_at.date() + timedelta(days=day_offset)
        for window in _windows_for_date(profile, local_date):
            start_raw, end_raw = window.split("-", 1)
            start_hour, start_minute = _parse_clock(start_raw, field="schedule.start")
            end_hour, end_minute = _parse_clock(end_raw, field="schedule.end")
            start = _resolve_local(
                datetime.combine(local_date, wall_time(start_hour, start_minute)),
                zone,
                end=False,
            )
            end_value = _resolve_local(
                datetime.combine(local_date, wall_time(end_hour, end_minute)),
                zone,
                end=True,
            )
            if end_value > start:
                intervals.append((start, end_value))
    return sorted(intervals, key=lambda item: item[0].astimezone(timezone.utc))


def _normalize_busy_intervals(
    values: Sequence[Mapping[str, Any]] | None,
) -> list[tuple[datetime, datetime]]:
    intervals: list[tuple[datetime, datetime]] = []
    for index, item in enumerate(values or []):
        if not isinstance(item, Mapping):
            raise HumanContactError(
                "HUMAN_CONTACT_EVALUATION_INVALID",
                f"busy_intervals[{index}] must be an object",
            )
        _reject_unknown_keys(item, {"start", "end"}, field=f"busy_intervals[{index}]")
        start = _parse_iso_datetime(item.get("start"), field=f"busy_intervals[{index}].start")
        end = _parse_iso_datetime(item.get("end"), field=f"busy_intervals[{index}].end")
        if end.astimezone(timezone.utc) <= start.astimezone(timezone.utc):
            raise HumanContactError(
                "HUMAN_CONTACT_EVALUATION_INVALID",
                f"busy_intervals[{index}] end must be after start",
            )
        intervals.append((start, end))
    intervals.sort(key=lambda item: item[0].astimezone(timezone.utc))
    return intervals


def _contains(interval: tuple[datetime, datetime], instant: datetime) -> bool:
    instant_utc = instant.astimezone(timezone.utc)
    return (
        interval[0].astimezone(timezone.utc)
        <= instant_utc
        < interval[1].astimezone(timezone.utc)
    )


def _intersections(
    schedule: Sequence[tuple[datetime, datetime]],
    busy: Sequence[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    result: list[tuple[datetime, datetime]] = []
    for schedule_start, schedule_end in schedule:
        for busy_start, busy_end in busy:
            start = max(schedule_start, busy_start)
            end = min(schedule_end, busy_end)
            if start < end:
                result.append((start, end))
    result.sort(key=lambda item: item[0].astimezone(timezone.utc))
    merged: list[tuple[datetime, datetime]] = []
    for start, end in result:
        if not merged or start.astimezone(timezone.utc) > merged[-1][1].astimezone(
            timezone.utc
        ):
            merged.append((start, end))
            continue
        previous_start, previous_end = merged[-1]
        if end.astimezone(timezone.utc) > previous_end.astimezone(timezone.utc):
            merged[-1] = (previous_start, end)
    return merged


def _first_available(
    schedule: Sequence[tuple[datetime, datetime]],
    busy: Sequence[tuple[datetime, datetime]],
    *,
    at: datetime,
) -> datetime | None:
    cursor_utc = at.astimezone(timezone.utc)
    horizon = cursor_utc + timedelta(days=MAX_HORIZON_DAYS)
    for start, end in schedule:
        candidate = max(start.astimezone(timezone.utc), cursor_utc)
        end_utc = end.astimezone(timezone.utc)
        if candidate >= end_utc or candidate > horizon:
            continue
        for busy_start, busy_end in busy:
            busy_start_utc = busy_start.astimezone(timezone.utc)
            busy_end_utc = busy_end.astimezone(timezone.utc)
            if busy_end_utc <= candidate or busy_start_utc >= end_utc:
                continue
            if busy_start_utc > candidate:
                break
            candidate = max(candidate, busy_end_utc)
            if candidate >= end_utc:
                break
        if candidate < end_utc and candidate <= horizon:
            return candidate.astimezone(start.tzinfo)
    return None


def _policy_revision(
    *,
    binding_revision: str,
    profile_revision: str,
    override: Mapping[str, Any] | None,
    calendar_revision: Any,
    adapter_configuration_revision: str,
) -> str:
    material = {
        "binding_revision": binding_revision or "absent",
        "profile_revision": profile_revision or "absent",
        "override": dict(override) if override is not None else "absent",
        "calendar_revision": calendar_revision if calendar_revision else "absent",
        "adapter_configuration_revision": adapter_configuration_revision or "absent",
    }
    digest = hashlib.sha256()
    digest.update(HUMAN_CONTACT_POLICY_DOMAIN)
    digest.update(b"\x00")
    digest.update(canonical_json(material))
    return "sha256:" + digest.hexdigest()


def unknown_human_contact_status(
    *, binding_revision: str = "", adapter_configuration_revision: str = ""
) -> dict[str, Any]:
    return {
        "schema": HUMAN_CONTACT_STATUS_SCHEMA,
        "status": "unknown",
        "basis": "none",
        "until": None,
        "next_contact_window": None,
        "policy_revision": _policy_revision(
            binding_revision=binding_revision,
            profile_revision="",
            override=None,
            calendar_revision=None,
            adapter_configuration_revision=adapter_configuration_revision,
        ),
        "source_freshness": {"calendar": "none", "checked_at": None},
        "breakthrough": [],
    }


def evaluate_human_contact_status(
    profile: Mapping[str, Any],
    binding: Mapping[str, Any],
    *,
    at: datetime,
    override: Mapping[str, Any] | None = None,
    busy_intervals: Sequence[Mapping[str, Any]] | None = None,
    calendar_freshness: str = "none",
    calendar_checked_at: datetime | None = None,
    adapter_active: bool = False,
    adapter_configuration_revision: str = "",
) -> dict[str, Any]:
    """Evaluate the closed D027 status without I/O or side effects."""

    if at.tzinfo is None or at.utcoffset() is None:
        raise HumanContactError(
            "HUMAN_CONTACT_EVALUATION_INVALID", "at must include a timezone offset"
        )
    normalized_profile = normalize_human_contact_profile(profile)
    normalized_binding = normalize_human_contact_binding(binding)
    if normalized_binding["profile_id"] != normalized_profile["profile_id"]:
        return unknown_human_contact_status(
            binding_revision=human_contact_binding_revision(normalized_binding),
            adapter_configuration_revision=adapter_configuration_revision,
        )
    if normalized_binding["profile_revision"] != normalized_profile["revision"]:
        return unknown_human_contact_status(
            binding_revision=human_contact_binding_revision(normalized_binding),
            adapter_configuration_revision=adapter_configuration_revision,
        )
    if calendar_freshness not in CALENDAR_FRESHNESS:
        raise HumanContactError(
            "HUMAN_CONTACT_EVALUATION_INVALID", "calendar freshness is invalid"
        )
    normalized_override = (
        normalize_human_contact_override(override) if override is not None else None
    )
    if (
        normalized_override is not None
        and normalized_override["profile_id"] != normalized_profile["profile_id"]
    ):
        normalized_override = None
    busy = _normalize_busy_intervals(busy_intervals)
    relevant_busy = busy if calendar_freshness == "current" else []
    calendar_revision: Any = None
    if busy_intervals is not None or calendar_freshness != "none":
        calendar_revision = {
            "freshness": calendar_freshness,
            "intervals": [
                {"start": _iso_utc(start), "end": _iso_utc(end)} for start, end in busy
            ],
        }
    policy_revision = _policy_revision(
        binding_revision=human_contact_binding_revision(normalized_binding),
        profile_revision=str(normalized_profile["revision"]),
        override=normalized_override,
        calendar_revision=calendar_revision,
        adapter_configuration_revision=adapter_configuration_revision,
    )
    source_freshness = {
        "calendar": calendar_freshness,
        "checked_at": _iso_utc(calendar_checked_at) if calendar_checked_at else None,
    }
    breakthrough = (
        ["A0"]
        if adapter_active
        and bool(normalized_profile["breakthrough"]["enabled"])
        else []
    )

    at_utc = at.astimezone(timezone.utc)
    if normalized_override is not None:
        override_start = _parse_iso_datetime(
            normalized_override["starts_at"], field="override.starts_at"
        ).astimezone(timezone.utc)
        override_end = _parse_iso_datetime(
            normalized_override["expires_at"], field="override.expires_at"
        ).astimezone(timezone.utc)
        if override_start <= at_utc < override_end:
            status_value = normalized_override["status"]
            return {
                "schema": HUMAN_CONTACT_STATUS_SCHEMA,
                "status": status_value,
                "basis": "override",
                "until": override_end.astimezone(ZoneInfo(normalized_profile["timezone"])).isoformat(),
                "next_contact_window": (
                    override_end.astimezone(ZoneInfo(normalized_profile["timezone"])).isoformat()
                    if status_value == "away"
                    else None
                ),
                "policy_revision": policy_revision,
                "source_freshness": source_freshness,
                "breakthrough": breakthrough,
            }

    schedule_configured = any(normalized_profile["schedule"][day] for day in WEEKDAYS)
    if not schedule_configured:
        return {
            **unknown_human_contact_status(
                binding_revision=human_contact_binding_revision(normalized_binding),
                adapter_configuration_revision=adapter_configuration_revision,
            ),
            "policy_revision": policy_revision,
            "source_freshness": source_freshness,
            "breakthrough": breakthrough,
        }

    schedule = _schedule_intervals(normalized_profile, at=at)
    effective_busy = _intersections(schedule, relevant_busy)
    current_schedule = next((item for item in schedule if _contains(item, at)), None)
    current_busy = next((item for item in effective_busy if _contains(item, at)), None)
    if current_busy is not None:
        next_window = _first_available(schedule, effective_busy, at=at)
        return {
            "schema": HUMAN_CONTACT_STATUS_SCHEMA,
            "status": "away",
            "basis": "calendar",
            "until": current_busy[1].isoformat(),
            "next_contact_window": next_window.isoformat() if next_window else None,
            "policy_revision": policy_revision,
            "source_freshness": source_freshness,
            "breakthrough": breakthrough,
        }
    if current_schedule is not None:
        next_busy_start = min(
            (
                item[0]
                for item in effective_busy
                if current_schedule[0] <= item[0] < current_schedule[1]
                and item[0].astimezone(timezone.utc) > at_utc
            ),
            default=current_schedule[1],
        )
        return {
            "schema": HUMAN_CONTACT_STATUS_SCHEMA,
            "status": "available",
            "basis": "schedule",
            "until": next_busy_start.isoformat(),
            "next_contact_window": None,
            "policy_revision": policy_revision,
            "source_freshness": source_freshness,
            "breakthrough": breakthrough,
        }
    next_window = _first_available(schedule, effective_busy, at=at)
    return {
        "schema": HUMAN_CONTACT_STATUS_SCHEMA,
        "status": "away",
        "basis": "schedule",
        "until": next_window.isoformat() if next_window else None,
        "next_contact_window": next_window.isoformat() if next_window else None,
        "policy_revision": policy_revision,
        "source_freshness": source_freshness,
        "breakthrough": breakthrough,
    }


def _zone_label(value: datetime) -> str:
    abbreviation = value.tzname() or ""
    if ZONE_ABBREVIATION_RE.fullmatch(abbreviation):
        return abbreviation
    offset = value.utcoffset() or timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    sign = "+" if total_minutes >= 0 else "-"
    absolute = abs(total_minutes)
    return f"UTC{sign}{absolute // 60:02d}:{absolute % 60:02d}"


def _context_time(value: str, *, at: datetime, timezone_name: str = "") -> str:
    parsed = _parse_iso_datetime(value, field="status time")
    if timezone_name:
        try:
            zone = ZoneInfo(timezone_name)
        except (ValueError, ZoneInfoNotFoundError):
            zone = parsed.tzinfo
        parsed = parsed.astimezone(zone)
    local_at = at.astimezone(parsed.tzinfo)
    prefix = "" if parsed.date() == local_at.date() else parsed.strftime("%a ")
    return f"{prefix}{parsed:%H:%M} {_zone_label(parsed)}"


def render_human_contact_context_line(
    status: Mapping[str, Any],
    *,
    profile_id: str = "",
    at: datetime,
    timezone_name: str = "",
) -> str:
    """Render the bounded pull-only agent context line."""

    status_value = str(status.get("status") or "unknown")
    if status_value not in STATUS_VALUES:
        status_value = "unknown"
    basis = str(status.get("basis") or "none")
    if basis not in BASIS_VALUES:
        basis = "none"
    invalid_profile = bool(profile_id) and not PROFILE_ID_RE.fullmatch(profile_id)
    if status_value == "unknown":
        line = "human contact: unknown — ask as usual; responses may take time"
    else:
        valid_profile = profile_id if PROFILE_ID_RE.fullmatch(profile_id) else ""
        prefix = f"human contact: {valid_profile} " if valid_profile else "human contact: "
        until_value = status.get("until") or status.get("next_contact_window")
        if until_value:
            until = _context_time(
                str(until_value), at=at, timezone_name=timezone_name
            )
            line = f"{prefix}{status_value} until {until} ({basis})"
        elif status_value == "away":
            line = (
                f"{prefix}away; no contact window in the next 14 days — "
                "keep working; queue questions"
            )
        else:
            line = f"{prefix}available ({basis})"
        if status_value == "away" and until_value:
            line += " — keep working; queue questions"
        if status_value == "away" and status.get("breakthrough") == ["A0"]:
            line += " · A0 may break through"
    if not invalid_profile and len(line.encode("utf-8")) <= MAX_CONTEXT_LINE_BYTES:
        return line
    fallback = f"human contact: {status_value} (details: agent-q human-contact status)"
    if len(fallback.encode("utf-8")) > MAX_CONTEXT_LINE_BYTES:
        raise AssertionError("fixed human-contact fallback exceeds its byte bound")
    return fallback


def human_contact_context_delivery_key(status: Mapping[str, Any], line: str) -> str:
    revision = str(status.get("policy_revision") or "")
    if not SHA256_REVISION_RE.fullmatch(revision):
        raise HumanContactError(
            "HUMAN_CONTACT_STATUS_INVALID", "policy_revision is invalid"
        )
    line_bytes = line.encode("utf-8")
    if len(line_bytes) > MAX_CONTEXT_LINE_BYTES:
        raise HumanContactError(
            "HUMAN_CONTACT_STATUS_INVALID", "context line exceeds 160 bytes"
        )
    material = {
        "policy_revision": revision,
        "line_sha256": hashlib.sha256(line_bytes).hexdigest(),
    }
    digest = hashlib.sha256()
    digest.update(HUMAN_CONTACT_CONTEXT_DOMAIN)
    digest.update(b"\x00")
    digest.update(canonical_json(material))
    return digest.hexdigest()


def plan_human_notification_delivery(
    status: Mapping[str, Any],
    *,
    store_id: str,
    item_id: str,
    attention_revision: str,
    attention_code: str,
    channel: str,
    adapter_active: bool,
    transport_authorized: bool,
    limit_available: bool,
) -> dict[str, Any]:
    """Return a transport-free D027 delivery disposition."""

    if adapter_active and not transport_authorized:
        raise HumanContactError(
            "HUMAN_CONTACT_ADAPTER_UNAUTHORIZED",
            "an adapter cannot be active without prior transport authority",
        )
    if not adapter_active:
        return {"action": "none", "reason": "no_adapter", "idempotency_key": None}
    material = {
        "store_id": store_id,
        "item_id": item_id,
        "attention_revision": attention_revision,
        "channel": channel,
    }
    digest = hashlib.sha256()
    digest.update(HUMAN_NOTIFICATION_KEY_DOMAIN)
    digest.update(b"\x00")
    digest.update(canonical_json(material))
    key = digest.hexdigest()
    away = status.get("status") == "away"
    breakthrough = attention_code == "A0" and status.get("breakthrough") == ["A0"]
    if away and not breakthrough:
        return {"action": "held", "reason": "away", "idempotency_key": key}
    if not limit_available:
        return {"action": "held", "reason": "limit", "idempotency_key": key}
    return {"action": "submit", "reason": "", "idempotency_key": key}


def human_notification_receipt_label(
    *, state: str, reason: str = "", channel_label: str
) -> str:
    labels = {
        ("held", "away"): "Held until your hours",
        ("held", "limit"): "Held by notification limit",
        ("submitted", ""): f"Sent to {channel_label} · not confirmed yet",
        ("delivered", ""): f"Delivered to {channel_label}",
        ("failed", ""): "Notification failed — it's here instead",
        ("indeterminate", ""): "Notification not confirmed",
    }
    try:
        return labels[(state, reason)]
    except KeyError as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_RECEIPT_INVALID", "receipt state and reason are invalid"
        ) from exc


def human_contact_handoff_text(
    status: Mapping[str, Any],
    *,
    participant: str,
    human_action_id: str = "",
    direct_blocker: bool = False,
    at: datetime,
) -> str:
    if status.get("status") != "away":
        return ""
    window = status.get("next_contact_window") or status.get("until")
    rendered = _context_time(str(window), at=at) if window else "a later contact window"
    if direct_blocker and HUMAN_ACTION_ID_RE.fullmatch(human_action_id):
        return f"Blocked on {participant} until {rendered} ({human_action_id})."
    return f"Question for {participant} queued; expected response after {rendered}."


def _read_private_toml(path: Path, *, maximum_bytes: int) -> Mapping[str, Any]:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise HumanContactError("HUMAN_CONTACT_CONFIG_MISSING", "configuration is absent") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration is not a regular private file"
        )
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration owner is invalid"
        )
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration permissions are not private"
        )
    if info.st_size > maximum_bytes:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration exceeds its byte bound"
        )
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            observed = os.fstat(descriptor)
            if observed.st_dev != info.st_dev or observed.st_ino != info.st_ino:
                raise HumanContactError(
                    "HUMAN_CONTACT_CONFIG_INVALID", "configuration changed while opening"
                )
            payload = os.read(descriptor, maximum_bytes + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration could not be read"
        ) from exc
    if len(payload) > maximum_bytes:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration exceeds its byte bound"
        )
    try:
        decoded = payload.decode("utf-8")
        parsed = tomllib.loads(decoded)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration is not valid UTF-8 TOML"
        ) from exc
    if not isinstance(parsed, Mapping):
        raise HumanContactError(
            "HUMAN_CONTACT_CONFIG_INVALID", "configuration must be a TOML table"
        )
    return parsed


def load_human_contact_status(
    authority_root: Path,
    *,
    store_id: str,
    participant: str,
    eligible_recipient: bool,
    at: datetime,
    adapter_active: bool = False,
    adapter_configuration_revision: str = "",
) -> dict[str, Any]:
    """Read one exact binding and return a public, privacy-bounded status envelope."""

    unknown = unknown_human_contact_status(
        adapter_configuration_revision=adapter_configuration_revision
    )
    if not eligible_recipient:
        return {
            **unknown,
            "context_line": render_human_contact_context_line(unknown, at=at),
            "configuration_status": "ineligible",
        }
    availability_root = authority_root / "availability"
    try:
        bindings = normalize_human_contact_bindings(
            _read_private_toml(
                availability_root / "bindings.toml", maximum_bytes=MAX_BINDINGS_BYTES
            )
        )
        binding = next(
            (
                item
                for item in bindings
                if item["store_id"] == store_id and item["participant"] == participant
            ),
            None,
        )
        if binding is None:
            return {
                **unknown,
                "context_line": render_human_contact_context_line(unknown, at=at),
                "configuration_status": "missing",
            }
        profile = normalize_human_contact_profile(
            _read_private_toml(
                availability_root / "profiles" / f"{binding['profile_id']}.toml",
                maximum_bytes=MAX_PROFILE_BYTES,
            )
        )
        override: Mapping[str, Any] | None = None
        override_path = availability_root / "overrides" / f"{binding['profile_id']}.toml"
        try:
            override = _read_private_toml(override_path, maximum_bytes=MAX_OVERRIDE_BYTES)
        except HumanContactError as exc:
            if exc.code != "HUMAN_CONTACT_CONFIG_MISSING":
                raise
        status = evaluate_human_contact_status(
            profile,
            binding,
            at=at,
            override=override,
            adapter_active=adapter_active,
            adapter_configuration_revision=adapter_configuration_revision,
        )
        if binding["profile_revision"] != profile["revision"]:
            configuration_status = "stale"
        elif status["status"] != "unknown" or any(profile["schedule"].values()):
            configuration_status = "configured"
        else:
            configuration_status = "no_hours"
        return {
            **status,
            "context_line": render_human_contact_context_line(
                status,
                profile_id=str(profile["profile_id"]),
                at=at,
                timezone_name=str(profile["timezone"]),
            ),
            "configuration_status": configuration_status,
        }
    except HumanContactError as exc:
        configuration_status = (
            "missing" if exc.code == "HUMAN_CONTACT_CONFIG_MISSING" else "invalid"
        )
        return {
            **unknown,
            "context_line": render_human_contact_context_line(unknown, at=at),
            "configuration_status": configuration_status,
        }
