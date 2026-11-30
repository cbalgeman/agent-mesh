#!/usr/bin/env python3
"""Example pinned, read-only Claude Code subscription driver (local V1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any


PROBE_REQUEST_SCHEMA = "agent-mesh.runtime-driver-probe-request.v1"
PROBE_RESPONSE_SCHEMA = "agent-mesh.runtime-driver-probe-response.v1"
LAUNCH_REQUEST_SCHEMA = "agent-mesh.runtime-driver-launch-request.v1"
ERROR_SCHEMA = "agent-mesh.runtime-driver-error.v1"
API_CREDENTIALS = (
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
)
ALTERNATE_AUTH_ROUTES = (
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID",
    "ANTHROPIC_IDENTITY_TOKEN_FILE",
)
MAX_INPUT_BYTES = 1024 * 1024
MAX_PROBE_OUTPUT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_ERROR_BYTES = 16 * 1024
PROBE_TIMEOUT_SECONDS = 10
LAUNCH_TIMEOUT_SECONDS = 180
READ_ONLY_TOOLS = ("Read", "Grep", "Glob")


class DriverError(RuntimeError):
    """Only literal, protocol-approved stage/code pairs cross the host boundary."""

    def __init__(self, stage: str, code: str):
        super().__init__(stage, code)
        self.stage = stage
        self.code = code


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _object(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def _request() -> dict[str, Any]:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise ValueError("request size invalid")
    return _object(raw)


def _subscription_environment() -> dict[str, str]:
    environment = os.environ.copy()
    if any(environment.get(name) for name in (*API_CREDENTIALS, *ALTERNATE_AUTH_ROUTES)):
        raise DriverError("authentication_billing", "unsupported")
    return environment


def _run(
    argv: list[str], *, stage: str, timeout: int,
    output_limit: int, prompt: bytes = b"", environment: dict[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    """Bound streams; stay in the Mesh host's owned group for descendant cleanup."""
    try:
        process = subprocess.Popen(
            argv, cwd=Path.cwd(), env=environment or os.environ.copy(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise DriverError(stage, "runtime_configuration" if stage == "launch" else "unavailable") from exc
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    overflow = threading.Event()
    io_failure = threading.Event()

    def drain(name: str, limit: int) -> None:
        pipe = getattr(process, name)
        try:
            while chunk := pipe.read(4096):
                if len(streams[name]) + len(chunk) > limit:
                    overflow.set()
                    process.kill()
                    return
                streams[name].extend(chunk)
        except OSError:
            io_failure.set()
        finally:
            pipe.close()

    def supply() -> None:
        try:
            process.stdin.write(prompt)
            process.stdin.close()
        except (BrokenPipeError, OSError):
            # Early provider rejection can close stdin before consuming the prompt.
            pass

    threads = [
        threading.Thread(target=drain, args=("stdout", output_limit), daemon=True),
        threading.Thread(target=drain, args=("stderr", MAX_ERROR_BYTES), daemon=True),
        threading.Thread(target=supply, daemon=True),
    ]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait()
    for thread in threads:
        thread.join(timeout=1)
    if overflow.is_set():
        raise DriverError(stage, "output_policy_rejection" if stage == "launch" else "unavailable")
    if timed_out or io_failure.is_set() or any(thread.is_alive() for thread in threads):
        raise DriverError(stage, "unknown_failure" if stage == "launch" else "unavailable")
    return process.returncode, bytes(streams["stdout"]), bytes(streams["stderr"])


def _probe(binary: str, args: list[str], stage: str, environment: dict[str, str]) -> tuple[int, bytes]:
    code, output, _error = _run(
        [binary, *args], stage=stage, timeout=PROBE_TIMEOUT_SECONDS,
        output_limit=MAX_PROBE_OUTPUT_BYTES, environment=environment,
    )
    return code, output


def _require_subscription(binary: str, environment: dict[str, str]) -> str:
    code, output = _probe(binary, ["--version"], "version", environment)
    if code != 0:
        raise DriverError("version", "unavailable")
    try:
        version = output.decode("utf-8").strip().split()[0]
    except (UnicodeError, IndexError) as exc:
        raise DriverError("version", "unavailable") from exc

    code, output = _probe(binary, ["auth", "status", "--json"], "authentication_billing", environment)
    # Claude documents exit 1 for logged-out status; its JSON is still evidence.
    if code not in {0, 1}:
        raise DriverError("authentication_billing", "unavailable")
    try:
        status = _object(output)
    except (ValueError, UnicodeError) as exc:
        raise DriverError("authentication_billing", "unavailable") from exc
    if status.get("loggedIn") is False:
        raise DriverError("authentication_billing", "authentication_required")
    if code != 0 or status.get("loggedIn") is not True:
        raise DriverError("authentication_billing", "unavailable")
    if status.get("authMethod") != "claude.ai" or status.get("subscriptionType") not in {
        "pro", "max", "team", "enterprise",
    }:
        raise DriverError("authentication_billing", "unsupported")
    return version


def probe(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("schema") != PROBE_REQUEST_SCHEMA:
        raise ValueError("probe schema invalid")
    binary = str(request.get("provider_binary", ""))
    if not Path(binary).is_absolute() or not Path(binary).is_file():
        raise DriverError("version", "unavailable")
    environment = _subscription_environment()
    version = _require_subscription(binary, environment)
    code, output = _probe(binary, ["--help"], "capabilities", environment)
    if code != 0:
        raise DriverError("capabilities", "unavailable")
    try:
        help_text = output.decode("utf-8")
    except UnicodeError as exc:
        raise DriverError("capabilities", "unavailable") from exc
    model = str(request.get("configured_model", ""))
    models = [model] if model in {"opus", "sonnet", "fable"} and model in help_text else []
    required_flags = (
        "--tools", "--allowedTools", "--safe-mode", "--strict-mcp-config",
        "--mcp-config", "--no-session-persistence", "--disable-slash-commands", "--no-chrome",
    )
    supports_tools = all(flag in help_text for flag in required_flags)
    supports_plan = "--permission-mode" in help_text and "plan" in help_text
    return {
        "schema": PROBE_RESPONSE_SCHEMA,
        "version": version,
        "models": models,
        "authentication_mode": "subscription",
        "billing_mode": "subscription",
        "capabilities": ["repository", "tools"] if supports_tools else ["repository"],
        "permission_modes": ["read-only"] if supports_plan else [],
    }


def _launch_failure(error: bytes) -> str:
    # Classify only known error markers; never return provider-controlled text.
    text = error.decode("utf-8", errors="replace").lower()
    if any(marker in text for marker in (
        "not logged in", "login expired", "oauth token has expired", "oauth token revoked",
        "authentication_error", "please run /login",
    )):
        return "authentication_drift"
    if any(marker in text for marker in (
        "unknown option", "invalid argument", "cannot be launched inside another claude code session",
        "raw mode is not supported",
    )):
        return "runtime_configuration"
    return "provider_rejection"


def launch(request: dict[str, Any]) -> str:
    if request.get("schema") != LAUNCH_REQUEST_SCHEMA:
        raise DriverError("launch", "runtime_configuration")
    if request.get("authentication_mode") != "subscription" or request.get("billing_mode") != "subscription":
        raise DriverError("launch", "runtime_configuration")
    if request.get("permission_mode") != "read-only":
        raise DriverError("launch", "runtime_configuration")
    capabilities = request.get("capabilities")
    if not isinstance(capabilities, list) or not {"repository", "tools"}.issubset(capabilities):
        raise DriverError("launch", "runtime_configuration")
    prompt = request.get("prompt")
    if not isinstance(prompt, str) or not prompt:
        raise DriverError("launch", "runtime_configuration")
    binary = str(request.get("provider_binary", ""))
    if not Path(binary).is_absolute() or not Path(binary).is_file():
        raise DriverError("launch", "runtime_configuration")
    try:
        environment = _subscription_environment()
        version = _require_subscription(binary, environment)
    except DriverError as exc:
        code = "authentication_drift" if exc.stage == "authentication_billing" else "runtime_configuration"
        raise DriverError("launch", code) from exc
    if version != request.get("version"):
        raise DriverError("launch", "runtime_configuration")

    environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    command = [
        binary, "--print", "--output-format", "json", "--model", str(request.get("model", "")),
        "--permission-mode", "plan", "--tools", ",".join(READ_ONLY_TOOLS),
        "--allowedTools", ",".join(READ_ONLY_TOOLS), "--safe-mode",
        "--no-session-persistence", "--disable-slash-commands", "--no-chrome",
        "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
    ]
    code, output, error = _run(
        command, stage="launch", timeout=LAUNCH_TIMEOUT_SECONDS,
        output_limit=MAX_RESPONSE_BYTES, prompt=prompt.encode("utf-8"), environment=environment,
    )
    if code != 0:
        raise DriverError("launch", _launch_failure(error))
    try:
        response = _object(output)
    except (ValueError, UnicodeError) as exc:
        raise DriverError("launch", "output_policy_rejection") from exc
    if response.get("is_error") is True:
        raise DriverError("launch", "provider_rejection")
    if response.get("is_error") is not False or not isinstance(response.get("result"), str):
        raise DriverError("launch", "output_policy_rejection")
    return response["result"]


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"probe", "launch"}:
        return 2
    try:
        request = _request()
        response = probe(request) if sys.argv[1] == "probe" else launch(request)
    except DriverError as exc:
        json.dump({"schema": ERROR_SCHEMA, "stage": exc.stage, "code": exc.code}, sys.stdout,
                  sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
        return 2
    except Exception:
        return 2
    if sys.argv[1] == "probe":
        json.dump(response, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
    else:
        sys.stdout.write(str(response))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
