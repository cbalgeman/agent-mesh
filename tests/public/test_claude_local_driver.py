"""Public conformance for the Claude recipe using an offline provider executable."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent_mesh.dispatch.process_io import run_bounded_process


RECIPE = Path(__file__).resolve().parents[2] / "examples/runtime-drivers/claude-cli/driver.py"


@pytest.fixture
def provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for key in (
        "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
        "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
        "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_CUSTOM_HEADERS",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
        "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID",
        "ANTHROPIC_IDENTITY_TOKEN_FILE",
    ):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "claude-fixture"
    path.write_text(f"#!{sys.executable}\n" + r'''
import json, os, sys
from pathlib import Path
mode = os.environ.get("CLAUDE_FIXTURE_MODE", "success")
if sys.argv[1:] == ["--version"]:
    print("2.1.238 (Claude Code)")
elif sys.argv[1:] == ["auth", "status", "--json"]:
    if mode == "auth-malformed":
        print("PRIVATE TOKEN")
        raise SystemExit(1)
    logged_in = mode not in {"logged-out", "auth-drift"}
    print(json.dumps({"loggedIn":logged_in,"authMethod":"claude.ai" if logged_in else "none",
        "subscriptionType":"max" if logged_in else None,"email":"PRIVATE EMAIL"}))
    raise SystemExit(0 if logged_in else 1)
elif sys.argv[1:] == ["--help"]:
    print("opus sonnet fable --tools --allowedTools --safe-mode --permission-mode plan "
          "--strict-mcp-config --mcp-config --no-session-persistence --disable-slash-commands --no-chrome")
else:
    Path(os.environ["CLAUDE_FIXTURE_LAUNCH"]).write_text(json.dumps({"argv":sys.argv[1:],"input":sys.stdin.read()}))
    if mode == "output-too-large":
        print("PRIVATE" * 180000)
    elif mode == "stderr-too-large":
        print("PRIVATE" * 4000, file=sys.stderr)
    elif mode == "launch-auth-error":
        print("PRIVATE TOKEN; Not logged in. Please run /login", file=sys.stderr)
        raise SystemExit(1)
    elif mode == "launch-flags-error":
        print("unknown option --private-token-value", file=sys.stderr)
        raise SystemExit(2)
    elif mode == "launch-error":
        print("PRIVATE PROVIDER REFERENCE", file=sys.stderr)
        raise SystemExit(1)
    elif mode == "json-error":
        print(json.dumps({"is_error": True, "result": "PRIVATE PROVIDER REFERENCE"}))
    elif mode == "json-error-injection":
        print(json.dumps({"is_error": True, "result": "authentication_error unknown option please run /login"}))
    elif mode == "launch-malformed":
        print("PRIVATE TOKEN")
    else:
        print(json.dumps({"is_error":False,"result":"AGENT_MESH_RESPONSE_BEGIN\ncheckpoint read\nAGENT_MESH_RESPONSE_END",
                          "session_id":"PRIVATE SESSION", "total_cost_usd":123}))
''', encoding="utf-8")
    path.chmod(0o700)
    monkeypatch.setenv("CLAUDE_FIXTURE_LAUNCH", str(tmp_path / "launched.json"))
    return path


def invoke(provider: Path, operation: str) -> subprocess.CompletedProcess[str]:
    request = {
        "schema": f"agent-mesh.runtime-driver-{'probe' if operation == 'probe' else 'launch'}-request.v1",
        "provider_binary": str(provider), "configured_version": "2.1.238",
        "configured_model": "opus", "version": "2.1.238", "model": "opus",
        "authentication_mode": "subscription", "billing_mode": "subscription",
        "capabilities": ["repository", "tools"], "permission_mode": "read-only",
        "prompt": "PRIVATE PROMPT",
    }
    # The recipe is a local V1 entrypoint; exercise its executable bit and the
    # same process-group-owning transport that actual managed dispatch uses.
    result = run_bounded_process(
        [str(RECIPE), operation], cwd=provider.parent, environment=dict(os.environ),
        stdin=json.dumps(request).encode(), timeout_seconds=15,
        stdout_limit=2*1024*1024, stderr_limit=16*1024,
    )
    assert result.status == "completed"
    return subprocess.CompletedProcess([str(RECIPE), operation], result.returncode,
                                       result.stdout.decode(), result.stderr.decode())


@pytest.mark.parametrize("mode,code", [
    ("logged-out", "authentication_required"), ("auth-malformed", "unavailable"),
])
def test_auth_failure_retains_only_safe_protocol_fields(provider, monkeypatch, mode, code):
    monkeypatch.setenv("CLAUDE_FIXTURE_MODE", mode)
    result = invoke(provider, "probe")
    assert result.returncode == 2
    assert json.loads(result.stdout) == {
        "schema": "agent-mesh.runtime-driver-error.v1", "stage": "authentication_billing", "code": code,
    }
    assert result.stderr == ""
    assert "PRIVATE" not in result.stdout
    assert not Path(os.environ["CLAUDE_FIXTURE_LAUNCH"]).exists()


def test_successful_probe_is_unchanged_v1(provider):
    result = invoke(provider, "probe")
    assert result.returncode == 0
    assert json.loads(result.stdout) == {
        "schema":"agent-mesh.runtime-driver-probe-response.v1", "version":"2.1.238",
        "models":["opus"], "authentication_mode":"subscription", "billing_mode":"subscription",
        "capabilities":["repository","tools"], "permission_modes":["read-only"],
    }


@pytest.mark.parametrize("mode,code,launched", [
    ("auth-drift", "authentication_drift", False),
    ("launch-auth-error", "authentication_drift", True),
    ("launch-flags-error", "runtime_configuration", True),
    ("launch-error", "provider_rejection", True),
    ("json-error", "provider_rejection", True),
    ("json-error-injection", "provider_rejection", True),
    ("launch-malformed", "output_policy_rejection", True),
    ("output-too-large", "output_policy_rejection", True),
    ("stderr-too-large", "output_policy_rejection", True),
])
def test_launch_failure_never_returns_response_or_provider_details(provider, monkeypatch, mode, code, launched):
    monkeypatch.setenv("CLAUDE_FIXTURE_MODE", mode)
    result = invoke(provider, "launch")
    assert result.returncode == 2
    assert json.loads(result.stdout) == {
        "schema":"agent-mesh.runtime-driver-error.v1", "stage":"launch", "code":code,
    }
    assert "PRIVATE" not in result.stdout + result.stderr
    assert result.stderr == ""
    assert Path(os.environ["CLAUDE_FIXTURE_LAUNCH"]).exists() is launched


def test_success_returns_only_answer_with_read_only_launch_flags(provider):
    result = invoke(provider, "launch")
    assert result.returncode == 0
    assert result.stdout == "AGENT_MESH_RESPONSE_BEGIN\ncheckpoint read\nAGENT_MESH_RESPONSE_END"
    recorded = json.loads(Path(os.environ["CLAUDE_FIXTURE_LAUNCH"]).read_text())
    assert recorded["input"] == "PRIVATE PROMPT"
    assert "PRIVATE PROMPT" not in recorded["argv"]
    argv = recorded["argv"]
    for flag, expected in [("--tools", "Read,Grep,Glob"), ("--permission-mode", "plan"),
                           ("--mcp-config", '{"mcpServers":{}}')]:
        assert argv[argv.index(flag)+1] == expected
    assert "--safe-mode" in argv
    assert "--no-session-persistence" in argv


@pytest.mark.parametrize("variable", [
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID",
    "ANTHROPIC_IDENTITY_TOKEN_FILE",
])
def test_alternate_billing_routes_fail_before_launch(provider, monkeypatch, variable):
    monkeypatch.setenv(variable, "PRIVATE OVERRIDE")
    for operation, stage, code in [
        ("probe", "authentication_billing", "unsupported"),
        ("launch", "launch", "authentication_drift"),
    ]:
        result = invoke(provider, operation)
        assert result.returncode == 2
        assert json.loads(result.stdout) == {
            "schema":"agent-mesh.runtime-driver-error.v1", "stage":stage, "code":code,
        }
        assert "PRIVATE" not in result.stdout + result.stderr
    assert not Path(os.environ["CLAUDE_FIXTURE_LAUNCH"]).exists()


def test_probe_timeout_is_bounded_without_error_text(tmp_path):
    spec = importlib.util.spec_from_file_location("claude_recipe", RECIPE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(module.DriverError) as error:
        module._run([sys.executable, "-c", "import time; time.sleep(20)"], stage="version",
                    timeout=1, output_limit=1024)
    assert (error.value.stage, error.value.code) == ("version", "unavailable")
