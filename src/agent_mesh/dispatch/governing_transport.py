"""Offline preparation and observed submission for D034 governed launch input.

This module has no process or provider integration.  Preparation is pure and
submission writes one already-prepared byte string without wrapping it again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any, Callable, Mapping, Protocol


HOST_PROMPT_MAX_BYTES = 192 * 1024
ADAPTER_PROMPT_MAX_BYTES = 200 * 1024
TRANSPORT_MAX_BYTES = 1024 * 1024
INPUT_TRANSPORT_CONTRACT = "agent-mesh.launch-input-transport.v1"
UNKNOWN_INPUT_TRANSPORT = "unknown"


class GoverningTransportError(ValueError):
    """A governed input cannot be prepared under the frozen authority."""


class ChildExitedBeforeComplete(OSError):
    """A writer observed that the child exited before accepting all input."""


class InputWriter(Protocol):
    """Minimal write-and-close surface used by :func:`submit_prepared`."""

    def write(self, data: bytes) -> int: ...

    def close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class PreparedSubmission:
    """Exact immutable bytes and digests prepared before the submission claim."""

    host_prompt: bytes = field(repr=False)
    adapter_prompt: bytes = field(repr=False)
    payload: bytes = field(repr=False)
    host_prompt_sha256: str
    host_prompt_bytes: int
    adapter_prompt_sha256: str
    adapter_prompt_bytes: int
    transport_sha256: str
    transport_bytes: int

    def __post_init__(self) -> None:
        _validate_prepared(self)

    @property
    def adapter_prepared(self) -> dict[str, str | int]:
        """Return the closed claim object for the already-prepared input."""

        return {
            "adapter_prompt_sha256": self.adapter_prompt_sha256,
            "adapter_prompt_bytes": self.adapter_prompt_bytes,
            "transport_sha256": self.transport_sha256,
            "transport_bytes": self.transport_bytes,
        }


@dataclass(frozen=True, slots=True)
class InputTransportObservation:
    """Observed local writes; this does not assert provider acceptance."""

    attempted_sha256: str
    attempted_bytes: int
    written_bytes: int
    write_calls: int
    closed_ok: bool
    failure: str

    @property
    def fully_written(self) -> bool:
        """Derive completion; this value is deliberately never persisted."""

        return (
            self.written_bytes == self.attempted_bytes and self.closed_ok and self.failure == "none"
        )

    def as_dict(self) -> dict[str, str | int | bool]:
        """Return the closed ``agent-mesh.launch-input-transport.v1`` object."""

        return {
            "attempted_sha256": self.attempted_sha256,
            "attempted_bytes": self.attempted_bytes,
            "written_bytes": self.written_bytes,
            "write_calls": self.write_calls,
            "closed_ok": self.closed_ok,
            "failure": self.failure,
        }


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _bounded(value: bytes, *, limit: int, hard_limit: int, name: str) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise GoverningTransportError(f"{name} budget must be a non-negative integer")
    if limit > hard_limit:
        raise GoverningTransportError(f"{name} budget exceeds the hard maximum {hard_limit}")
    if len(value) > limit:
        raise GoverningTransportError(f"{name} exceeds its {limit}-byte budget")


def _validate_prepared(prepared: PreparedSubmission) -> None:
    byte_fields = {
        "host prompt": prepared.host_prompt,
        "adapter prompt": prepared.adapter_prompt,
        "transport": prepared.payload,
    }
    if any(type(value) is not bytes for value in byte_fields.values()):
        raise GoverningTransportError("prepared inputs must be immutable bytes")
    for name, value in byte_fields.items():
        try:
            value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GoverningTransportError(f"{name} must be valid UTF-8") from exc
    if prepared.adapter_prompt != prepared.payload:
        raise GoverningTransportError("one-shot adapter and transport bytes must be identical")
    facts = (
        (
            "host prompt",
            prepared.host_prompt,
            prepared.host_prompt_sha256,
            prepared.host_prompt_bytes,
            HOST_PROMPT_MAX_BYTES,
        ),
        (
            "adapter prompt",
            prepared.adapter_prompt,
            prepared.adapter_prompt_sha256,
            prepared.adapter_prompt_bytes,
            ADAPTER_PROMPT_MAX_BYTES,
        ),
        (
            "transport",
            prepared.payload,
            prepared.transport_sha256,
            prepared.transport_bytes,
            TRANSPORT_MAX_BYTES,
        ),
    )
    for name, value, digest, count, hard_limit in facts:
        if type(count) is not int or count < 0 or count != len(value) or digest != _sha256(value):
            raise GoverningTransportError(f"prepared {name} digest or byte count is invalid")
        if len(value) > hard_limit:
            raise GoverningTransportError(f"prepared {name} exceeds its hard byte maximum")


def validate_one_shot_authority(authority: Mapping[str, Any]) -> None:
    """Require the frozen Codex one-shot facts used by this transport seam.

    The policy schema remains responsible for validating the full closed
    authority, including its digests, privacy class, and repository scope.
    """

    if not isinstance(authority, Mapping):
        raise GoverningTransportError("adapter authority must be an object")
    expected = {
        "schema": "agent-mesh.governing-adapter-authority.v2",
        "runtime_adapter_id": "codex-cli",
        "delivery_level": "host_input_only",
        "launcher": "pty_stdout_pipe_stdin",
        "input_transport_contract": INPUT_TRANSPORT_CONTRACT,
        "resumable": False,
    }
    mismatched = [
        key
        for key, value in expected.items()
        if (authority.get(key) is not False if key == "resumable" else authority.get(key) != value)
    ]
    if mismatched:
        raise GoverningTransportError(
            "adapter authority is not eligible for one-shot governed input: "
            + ", ".join(mismatched)
        )


def prepare_submission(
    host_prompt: str,
    wrapper: Callable[[str], str | bytes],
    *,
    adapter_authority: Mapping[str, Any],
    host_budget: int = HOST_PROMPT_MAX_BYTES,
    adapter_budget: int = ADAPTER_PROMPT_MAX_BYTES,
    transport_budget: int = TRANSPORT_MAX_BYTES,
) -> PreparedSubmission:
    """Purely wrap and encode one exact one-shot submission under byte budgets."""

    if not isinstance(host_prompt, str):
        raise GoverningTransportError("host prompt must be text")
    if not callable(wrapper):
        raise GoverningTransportError("adapter wrapper must be callable")
    validate_one_shot_authority(adapter_authority)

    host_bytes = host_prompt.encode("utf-8")
    _bounded(
        host_bytes,
        limit=host_budget,
        hard_limit=HOST_PROMPT_MAX_BYTES,
        name="host prompt",
    )
    wrapped = wrapper(host_prompt)
    if isinstance(wrapped, str):
        adapter_bytes = wrapped.encode("utf-8")
    elif isinstance(wrapped, bytes):
        adapter_bytes = bytes(wrapped)
    else:
        raise GoverningTransportError("adapter wrapper must return text or bytes")
    try:
        adapter_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GoverningTransportError("adapter prompt must be valid UTF-8") from exc
    _bounded(
        adapter_bytes,
        limit=adapter_budget,
        hard_limit=ADAPTER_PROMPT_MAX_BYTES,
        name="adapter prompt",
    )

    # Codex one-shot stdin transports the exact adapter bytes with no second
    # transform.  Keeping a separate payload field makes that equality explicit.
    payload = adapter_bytes
    _bounded(
        payload,
        limit=transport_budget,
        hard_limit=TRANSPORT_MAX_BYTES,
        name="transport",
    )
    return PreparedSubmission(
        host_prompt=host_bytes,
        adapter_prompt=adapter_bytes,
        payload=payload,
        host_prompt_sha256=_sha256(host_bytes),
        host_prompt_bytes=len(host_bytes),
        adapter_prompt_sha256=_sha256(adapter_bytes),
        adapter_prompt_bytes=len(adapter_bytes),
        transport_sha256=_sha256(payload),
        transport_bytes=len(payload),
    )


def submit_prepared(prepared: PreparedSubmission, writer: InputWriter) -> InputTransportObservation:
    """Write the prepared payload once, continuing only short positive writes.

    The function never invokes an adapter wrapper and never restarts from byte
    zero.  A zero-length write ends the attempt as ``partial_write``.
    """

    if not isinstance(prepared, PreparedSubmission):
        raise TypeError("prepared must be PreparedSubmission")
    _validate_prepared(prepared)
    payload = prepared.payload
    offset = 0
    write_calls = 0
    failure = "none"
    try:
        while offset < len(payload):
            write_calls += 1
            try:
                written = writer.write(payload[offset:])
            except BrokenPipeError:
                failure = "broken_pipe"
                break
            except ChildExitedBeforeComplete:
                failure = "child_exited_before_complete"
                break
            except TimeoutError:
                failure = "timeout"
                break
            except Exception:
                failure = "write_error"
                break
            if isinstance(written, bool) or not isinstance(written, int):
                failure = "write_error"
                break
            if written <= 0:
                failure = "partial_write"
                break
            if written > len(payload) - offset:
                failure = "write_error"
                break
            offset += written
    finally:
        try:
            writer.close()
            closed_ok = True
        except Exception:
            closed_ok = False
            if failure == "none":
                failure = "close_error"

    return InputTransportObservation(
        attempted_sha256=prepared.transport_sha256,
        attempted_bytes=prepared.transport_bytes,
        written_bytes=offset,
        write_calls=write_calls,
        closed_ok=closed_ok,
        failure=failure,
    )
