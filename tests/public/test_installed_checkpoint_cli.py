"""Exercise advertised protocols through the installed console entry points."""

from __future__ import annotations

import json
import os
import subprocess
import sysconfig
from pathlib import Path

import pytest


@pytest.mark.skipif(
    os.environ.get("AGENT_MESH_TEST_INSTALLED_CLI") != "1",
    reason="requires an isolated wheel installation and both installed console scripts",
)
def test_installed_console_scripts_execute_discovered_checkpoint_protocols(tmp_path: Path) -> None:
    scripts = Path(os.environ.get("AGENT_MESH_INSTALLED_SCRIPTS") or sysconfig.get_path("scripts"))
    executables = {name: scripts / name for name in ("agent-mesh", "agent-q")}
    assert all(path.is_file() for path in executables.values())
    environment = os.environ.copy()
    for name in ("PYTHONPATH", "AGENT_MESH_INSTANCE_ID", "AGENT_MESH_ROOT"):
        environment.pop(name, None)
    environment["AGENT_MESH_CONFIG_HOME"] = str(tmp_path / "registry")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    def run(argv: list[str], *, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(executables[argv[0]]), *argv[1:]], cwd=tmp_path, env=environment,
            input=stdin, capture_output=True, text=True, timeout=30, check=False,
        )

    def succeed(argv: list[str]) -> str:
        result = run(argv)
        assert result.returncode == 0, (argv[:3], result.stdout, result.stderr)
        return result.stdout.strip()

    succeed(["agent-mesh", "init", "--participants", "human,agent,reviewer", "--human-approvers",
             "human", "--default-sender", "human", "--no-register"])
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    doctor_result = run(["agent-mesh", "doctor", "--json"])
    assert doctor_result.returncode in {0, 1}, doctor_result.stderr
    doctor = json.loads(doctor_result.stdout)
    package = doctor["package"]
    assert package["version"] == package["distribution_version"]
    assert package["projection_version"].isdigit()
    assert package["code_fingerprint_status"] == "verified"
    assert len(package["code_fingerprint"]) == 64
    assert Path(package["module_path"]).is_relative_to(Path(package["distribution_location"]))
    succeed(["agent-mesh", "instance", "register", "--participant", "agent", "--provider",
             "fixture", "--handle", "agent-checkpoint-reader", "--actor", "human"])
    succeed(["agent-mesh", "instance", "register", "--participant", "reviewer", "--provider",
             "fixture", "--handle", "reviewer-checkpoint-reader", "--actor", "human"])
    environment["AGENT_MESH_INSTANCE_ID"] = "agent-checkpoint-reader"
    instances = json.loads(succeed(["agent-q", "instances", "list", "--status", "active", "--json"]))
    assert {item["handle"] for item in instances} == {
        "agent-checkpoint-reader",
        "reviewer-checkpoint-reader",
    }
    empty_bootstrap = json.loads(succeed(["agent-q", "context", "bootstrap"]))
    assert empty_bootstrap["complete"] is True
    empty_rules = json.loads(
        succeed(["agent-q", "decisions", "rules", "--lane", "release", "--json"])
    )
    assert empty_rules["complete"] is True
    assert empty_rules["items"] == []
    environment.pop("AGENT_MESH_INSTANCE_ID")
    succeed(["agent-mesh", "decision", "propose", "--id", "D900", "--title", "Protocol fixture",
             "--tier", "implementation_plan", "--context", "Exercise installed discovery.",
             "--decision", "Emit the advertised schema."])
    request_id = succeed(["agent-mesh", "request", "--from", "human", "--to", "agent",
                          "Protocol handoff", "Inspect the exact checkpoint."])
    for index in range(24):
        succeed([
            "agent-mesh", "backlog", "create", "--title", f"Mature fixture item {index:02d}",
            "--lane", "protocol-fixture", "--status", "open",
        ])
    environment["AGENT_MESH_INSTANCE_ID"] = "agent-checkpoint-reader"
    bootstrap = json.loads(succeed(["agent-q", "context", "bootstrap", "--full"]))
    assert bootstrap["repository"]["event_seq"] >= 28
    protocols = bootstrap["protocols"]
    assert {row["protocol_id"] for row in protocols}.issuperset(
        {"checkpoint_save", "checkpoint_resume", "human_action_context", "agent_rulings", "decision_rules"}
    )
    # New advertised actions require an explicit fixture/authority review before
    # this installed smoke invokes them. contract_text is a safe-negative case.
    assert {row["protocol_id"] for row in protocols} == {
        "session_bootstrap", "task_preflight", "pre_edit", "pre_write",
        "resume_refresh", "compaction_refresh", "reference_resolution", "change_review",
        "contract_text", "checkpoint_save", "checkpoint_resume", "human_action_context",
        "agent_rulings", "decision_rules",
    }
    payload = {
        "lane": "protocol-fixture", "objective": "Inspect the same checkpoint.",
        "verified_completed_summary": "No work is claimed complete.",
        "stop_line": "No provider session was launched.",
        "next_safe_action": "Inspect the checkpoint.", "refs": ["D900", request_id],
        "user_steering": ["Keep one checkpoint."], "acceptance_criteria": ["Discovery works."],
        "constraints": ["Human approval remains human-only."],
        "next_work": [{"action": "Inspect the checkpoint.", "reason": "Verify discovery.",
                       "backlog_ref": None, "unresolved_reason": "Disposable fixture."}],
    }
    results = {}
    save_command = None
    for protocol in protocols:
        identifier = protocol["protocol_id"]
        argv = list(protocol["argv_prefix"])
        stdin = None
        if identifier == "task_preflight":
            argv += ["--path", "AGENTS.md"]
        elif identifier in {"pre_edit", "pre_write"}:
            stdin = json.dumps({"schema": "agent-mesh.decision-hook-request.v1",
                                "boundary": "edit" if identifier == "pre_edit" else "write",
                                "paths": ["AGENTS.md"]})
        elif identifier == "reference_resolution":
            argv += ["D900"]
        elif identifier == "checkpoint_save":
            argv += ["--from", "agent", "--operation-key", "installed-checkpoint", "--json", json.dumps(payload)]
            save_command = argv
        elif identifier == "checkpoint_resume":
            argv += ["--lane", "protocol-fixture"]
        elif identifier == "human_action_context":
            argv += ["--recipient", "human", "--lane", "protocol-fixture"]
        elif identifier == "agent_rulings":
            argv += ["--request", request_id]
        elif identifier == "decision_rules":
            argv += ["--decision", "D900"]
        elif identifier == "contract_text":
            decision = json.loads(succeed(["agent-q", "decisions", "show", "D900", "--json"]))
            argv += ["--repo", str(tmp_path.resolve()),
                     "--store-id", bootstrap["repository"]["store_id"],
                     "--decision", "D900",
                     "--decision-revision-sha256", decision["decision"]["revision_sha256"],
                     "--path", "AGENTS.md", "--sha256", "0" * 64]
        result = run(argv, stdin=stdin)
        assert result.stdout, (identifier, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        assert output["schema"] == protocol["output_schema"], identifier
        if identifier in {"checkpoint_save", "checkpoint_resume"}:
            assert result.returncode == 0, (identifier, output)
        if identifier == "contract_text":
            assert result.returncode == 3, output
            assert output["document"]["status"] == "unsafe", output
            assert output["document"]["reason"] == "not_bound_to_decision_revision", output
        results[identifier] = output
    saved, resumed = results["checkpoint_save"], results["checkpoint_resume"]
    assert saved["handoff_id"] == resumed["handoff"]["id"]
    assert saved["revision_sha256"] == resumed["handoff"]["revision_sha256"]
    assert resumed["complete"] is True
    assert resumed["handoff"]["author_instance"] == "agent-checkpoint-reader"
    assert save_command is not None
    before_retry = (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes()
    retried = json.loads(succeed(save_command))
    assert retried["created"] is False and retried["handoff_id"] == saved["handoff_id"]
    assert (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes() == before_retry
