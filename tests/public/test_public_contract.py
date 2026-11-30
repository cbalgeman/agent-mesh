from __future__ import annotations

import io
import json
import subprocess
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from agent_mesh.cli import mail as mail_cli
from agent_mesh.cli import q as q_cli
from agent_mesh.config import load_config
from agent_mesh.core.chain import verify_chain
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.context_delivery import load_lifecycle_mapping
from agent_mesh.core.hashing import SENTINEL_PREV_HASH, canonical_json
from agent_mesh.store.rebuild import (
    AgentInstanceStopLine,
    DECISION_TRANSITION_INVALID,
    DecisionStopLine,
    projection_is_current,
    read_event_records,
    rebuild_all,
    validate_event_projection,
)
from agent_mesh.store.read_model import open_read_model
from agent_mesh.store.sqlite import connect, set_meta
from agent_mesh import workbench

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _InteractiveInput(io.StringIO):
    def isatty(self) -> bool:
        return True


def _init_project(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(root)
    assert (
        mail_cli.main(
            [
                "init",
                "--participants",
                "human,agent",
                "--human-approvers",
                "human",
                "--default-sender",
                "human",
                "--no-register",
            ]
        )
        == 0
    )
    capsys.readouterr()


def test_smoke_request_response_and_bounded_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    config = load_config(tmp_path)
    assert config.decision_approval.human_approvers == ("human",)
    assert config.decision_approval_authority_mode == "explicit_human_approvers"

    assert (
        mail_cli.main(
            ["request", "--from", "human", "--to", "agent", "Review change", "Check the patch."]
        )
        == 0
    )
    request_id = capsys.readouterr().out.strip().splitlines()[-1]
    assert request_id.startswith("REQ-")

    assert mail_cli.main(["respond", "--from", "agent", request_id, "Reviewed", "No blocker."]) == 0
    response_id = capsys.readouterr().out.strip().splitlines()[-1]
    assert response_id.startswith("RES-")

    assert q_cli.main(["packet", "--id", request_id]) == 0
    packet = capsys.readouterr().out
    assert request_id in packet
    assert response_id in packet
    assert "Check the patch." in packet
    assert "No blocker." in packet


def test_status_rejects_future_mail_schema_without_mutating_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    config = load_config(tmp_path)
    event = Event(
        event_id="ev_01M2Y7H0000000000000000000",
        event_seq=1,
        actor="agent",
        kind="req_created",
        entity_id="REQ-20260920T000000Z-AGENT-00001",
        thread_id="REQ-20260920T000000Z-AGENT-00001",
        prev_event_hash=SENTINEL_PREV_HASH,
        payload={
            "from": "agent",
            "to": ["human"],
            "title": "Future mail fixture",
            "body": "Synthetic public compatibility fixture.",
            "mail_schema_version": 7,
        },
    )
    config.events_path.write_bytes(canonical_json(event.to_dict()) + b"\n")
    before = {
        path.relative_to(config.agent_dir): path.read_bytes()
        for path in config.agent_dir.rglob("*")
        if path.is_file()
    }

    assert q_cli.main(["status"]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "agent-q: unsupported mail schema_version=7\n"
    after = {
        path.relative_to(config.agent_dir): path.read_bytes()
        for path in config.agent_dir.rglob("*")
        if path.is_file()
    }
    assert after == before


def test_agent_ruling_public_contract_is_bounded_and_non_governing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "instance",
                "register",
                "--participant",
                "agent",
                "--provider",
                "test",
                "--handle",
                "agent-ruling-public",
                "--actor",
                "human",
            ]
        )
        == 0
    )
    capsys.readouterr()
    scope = {
        "schema": "agent-mesh.open-request-ruling-scope.v1",
        "instance_handle": "agent-ruling-public",
        "allowed_dispositions": ["advice_only"],
        "targets": [{"kind": "repository_path", "path": "src/example.py"}],
    }
    assert (
        mail_cli.main(
            [
                "request",
                "--to-instance",
                "agent-ruling-public",
                "--ruling-scope-json",
                json.dumps(scope),
                "Assess one bounded choice",
                "Return advice; this request grants no execution authority.",
            ]
        )
        == 0
    )
    request_id = capsys.readouterr().out.strip()
    assert q_cli.main(["rulings", "authority", request_id, "--json"]) == 0
    authority = json.loads(capsys.readouterr().out)
    content = {
        "question": "Which local parser boundary is least disruptive?",
        "ruling": "Reuse the existing projection boundary.",
        "targets": [{"kind": "repository_path", "path": "src/example.py"}],
        "reversibility": "fully_reversible",
        "disposition": "advice_only",
        "assumptions": ["The projection remains the canonical read surface."],
        "assumptions_none": False,
    }
    assert (
        mail_cli.main(
            [
                "--instance",
                "agent-ruling-public",
                "ruling",
                "record",
                "--from",
                "agent",
                "--request",
                request_id,
                "--authority-revision",
                authority["authority_revision_sha256"],
                "--operation-key",
                "public:ruling:1",
                "--json",
                json.dumps(content),
            ]
        )
        == 0
    )
    ruling_id, revision_sha = capsys.readouterr().out.strip().split("\t")
    assert ruling_id.startswith("RUL-")
    assert len(revision_sha) == 64

    assert q_cli.main(["rulings", "show", ruling_id, "--json"]) == 0
    ruling = json.loads(capsys.readouterr().out)
    assert ruling["disposition"] == "advice_only"
    assert ruling["authority_basis"][0]["request_id"] == request_id
    assert ruling["assumptions"] == [
        "The projection remains the canonical read surface."
    ]
    assert q_cli.main(["refs", "resolve", ruling_id, "--json"]) == 0
    reference = json.loads(capsys.readouterr().out)["resolutions"][0]
    assert reference["authority_class"] == "evidence_only"
    assert "not human approval" in reference["warnings"][0]

    contract = " ".join(
        (PROJECT_ROOT / "docs" / "domains" / "agent-rulings.md")
        .read_text(encoding="utf-8")
        .split()
    )
    assert "It is not approval, project policy, a work request" in contract
    assert "Acknowledge receipt — not approval" in contract
    assert "Saving creates only a Proposed decision" in contract


def test_human_action_configuration_replays_as_human_with_active_instance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert mail_cli.main([
        "instance", "register", "--participant", "human", "--provider", "test",
        "--handle", "human-test-session", "--actor", "human",
    ]) == 0
    capsys.readouterr()
    config = load_config(tmp_path)
    with open_read_model(config) as prefix:
        assert prefix.conn.execute(
            "SELECT COUNT(*) FROM agent_instances WHERE participant='human' AND status='active'"
        ).fetchone()[0] == 1
        prefix_seq = prefix.event_seq

    configured = workbench.configure_human_actions(
        tmp_path, enabled=True, recipients=["human"], curators=[],
        wake={"policy": "off", "budget": {}},
        expected_revision_sha256="0" * 64, actor="human",
    )
    canonical = config.events_path.read_bytes()
    records = read_event_records(config.events_path)
    event = records[-1]
    assert event["event_seq"] == prefix_seq + 1
    assert event["kind"] == "human_action_configuration_revised"
    assert event["actor"] == "human"
    assert not event.get("actor_instance_id")
    assert event["payload"]["human_source"] == "workbench"
    assert verify_chain(config.events_path).ok

    # Historical authorship depends on the persisted authority, not today's approvers.
    changed_config = replace(
        config,
        decision_approval=replace(config.decision_approval, human_approvers=("new-human",)),
    )
    with open_read_model(changed_config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT actor, actor_instance_id FROM human_action_events WHERE event_id=?",
            (event["event_id"],),
        ).fetchone()
        assert row is not None
        assert dict(row) == {"actor": "human", "actor_instance_id": ""}
        assert snapshot.conn.execute(
            "SELECT status FROM agent_instances WHERE participant='human'"
        ).fetchone()[0] == "active"
        projected_revision = snapshot.conn.execute(
            "SELECT revision_sha256 FROM human_action_configuration"
        ).fetchone()[0]
        assert projected_revision == configured["configuration"]["revision_sha256"]

    # A stale projection must not turn this Workbench read into a hidden write.
    # The status is derived from verified canonical state in memory while the
    # on-disk projection and canonical bytes remain untouched.
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        set_meta(conn, "projection_version", "23")
        conn.commit()
    finally:
        conn.close()
    assert not projection_is_current(config)
    assert workbench.human_action_configuration_status(tmp_path)["enabled"] is True
    assert not projection_is_current(config)
    assert config.events_path.read_bytes() == canonical

    # Both domain discovery and unrelated preflight must read the same new event.
    assert q_cli.main(["human-actions", "context", "--recipient", "human", "--lane", "review", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["complete"] is True
    assert q_cli.main(["decisions", "preflight", "--path", "src/example.py", "--json"]) == 0
    preflight = json.loads(capsys.readouterr().out)
    assert preflight["complete"] is True
    assert preflight["repository"]["event_seq"] == event["event_seq"]
    assert q_cli.main(["backlog", "list"]) == 0
    capsys.readouterr()
    assert config.events_path.read_bytes() == canonical

    # Adding an AI identity is never a repair for a directly human-authored event.
    forged = deepcopy(records)
    forged[-1]["actor_instance_id"] = next(
        record["entity_id"] for record in records if record["kind"] == "agent_instance_registered"
    )
    with pytest.raises(AgentInstanceStopLine, match="AGENT_INSTANCE_FORBIDDEN_FOR_HUMAN_EVENT"):
        validate_event_projection(config, forged)
    unbound = deepcopy(records)
    del unbound[-1]["payload"]["human_source"]
    with pytest.raises(AgentInstanceStopLine, match="AGENT_INSTANCE_REQUIRED"):
        validate_event_projection(config, unbound)
    future = deepcopy(records)
    future[-1]["kind"] = "human_action_future_control"
    future[-1]["payload"]["schema"] = "agent-mesh.human-action.v1"
    with pytest.raises(AgentInstanceStopLine, match="AGENT_INSTANCE_REQUIRED"):
        validate_event_projection(config, future)


def test_human_action_public_contract_is_opt_in_bounded_and_selector_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "instance",
                "register",
                "--participant",
                "agent",
                "--provider",
                "test",
                "--handle",
                "agent-needs-you",
                "--actor",
                "human",
            ]
        )
        == 0
    )
    capsys.readouterr()
    configured = workbench.configure_human_actions(
        tmp_path,
        enabled=True,
        recipients=["human"],
        curators=[],
        wake={"policy": "off", "budget": {}},
        expected_revision_sha256="0" * 64,
        actor="human",
    )
    config_revision = configured["configuration"]["revision_sha256"]
    assert (
        mail_cli.main(
            [
                "request",
                "--to-instance",
                "agent-needs-you",
                "Choose one exact boundary",
                "Compare the already validated options.",
            ]
        )
        == 0
    )
    request_id = capsys.readouterr().out.strip()
    config = load_config(tmp_path)
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        body_sha = str(
            conn.execute(
                "SELECT body_sha FROM messages WHERE id=?", (request_id,)
            ).fetchone()[0]
        )
    finally:
        conn.close()
    assert (
        mail_cli.main(
            [
                "--instance",
                "agent-needs-you",
                "human-action",
                "create",
                "--from",
                "agent",
                "--configuration-revision",
                config_revision,
                "--operation-key",
                "public:human-action:1",
                "--json",
                json.dumps(
                    {
                        "recipient": "human",
                        "kind": "choice",
                        "reason": "One release boundary remains open.",
                        "ask": "Choose the release boundary.",
                        "choice_options": [
                            {
                                "id": "A",
                                "label": "Ship",
                                "description": "Ship the validated boundary.",
                            },
                            {
                                "id": "B",
                                "label": "Wait",
                                "description": "Wait for more evidence.",
                            },
                        ],
                        "recommended_choice_id": "A",
                        "consequence": "The release scope remains open.",
                        "source_ref": {
                            "kind": "canonical_reference",
                            "domain": "request",
                            "public_id": request_id,
                            "revision_sha256": body_sha,
                        },
                    }
                ),
            ]
        )
        == 0
    )
    action_id, _revision = capsys.readouterr().out.strip().split("\t")
    assert q_cli.main(["human-actions", "list", "--recipient", "human", "--json"]) == 0
    queue = json.loads(capsys.readouterr().out)
    assert queue["items"][0]["id"] == action_id
    assert queue["items"][0]["attention"]["label"] == "Needs triage"
    assert queue["items"][0]["choice_options"][0]["id"] == "A"
    assert queue["items"][0]["recommended_choice_id"] == "A"

    assert q_cli.main(["human-actions", "context", "--recipient", "human", "--json"]) == 2
    missing_selector = capsys.readouterr()
    assert missing_selector.out == ""
    assert "queue was not widened" in missing_selector.err
    assert (
        q_cli.main(
            [
                "human-actions",
                "context",
                "--recipient",
                "human",
                "--source",
                request_id,
                "--json",
            ]
        )
        == 0
    )
    context = json.loads(capsys.readouterr().out)
    assert context["items"][0]["id"] == action_id
    assert (
        q_cli.main(
            [
                "human-actions",
                "context",
                "--recipient",
                "human",
                "--source",
                request_id,
                "--changed-since-json",
                json.dumps(context["cursor"]),
                "--json",
            ]
        )
        == 0
    )
    unchanged = json.loads(capsys.readouterr().out)
    assert unchanged["freshness"]["status"] == "unchanged"
    assert unchanged["items"] == []

    contract = " ".join(
        (PROJECT_ROOT / "docs" / "domains" / "human-actions.md")
        .read_text(encoding="utf-8")
        .split()
    )
    assert "They are optional and disabled until a human configures them" in contract
    assert "A text response cannot approve a decision" in contract
    assert "never widens into the recipient's whole queue" in contract


def test_handoff_public_contract_is_bounded_selector_safe_and_non_executing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "instance",
                "register",
                "--participant",
                "agent",
                "--provider",
                "test",
                "--handle",
                "agent-resume-public",
                "--actor",
                "human",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        mail_cli.main(
            [
                "request",
                "--to-instance",
                "agent-resume-public",
                "Resume one release lane",
                "Sensitive full body marker must not be copied into the handoff.",
            ]
        )
        == 0
    )
    request_id = capsys.readouterr().out.strip()
    config = load_config(tmp_path)
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        body_sha = str(
            conn.execute(
                "SELECT body_sha FROM messages WHERE id=?", (request_id,)
            ).fetchone()[0]
        )
    finally:
        conn.close()
    reference = {
        "kind": "canonical_reference",
        "domain": "request",
        "public_id": request_id,
        "revision_sha256": body_sha,
    }
    content = {
        "lane": "release",
        "objective": "Finish the exact release gates.",
        "verified_completed_summary": "The source request exists; no gate is claimed complete.",
        "verified_completed": [],
        "stop_line": "No push or publication occurred.",
        "open_questions": ["Does the focused gate pass?"],
        "next_safe_action": "Run the exact focused gate.",
        "refs": [reference],
        "assumptions": [],
        "risks": [],
        "unverified_notes": ["The focused gate has not run."],
        "supersedes": "",
    }
    assert (
        mail_cli.main(
            [
                "--instance",
                "agent-resume-public",
                "handoff",
                "write",
                "--from",
                "agent",
                "--operation-key",
                "public:handoff:1",
                "--json",
                json.dumps(content),
            ]
        )
        == 0
    )
    handoff_id, revision_sha = capsys.readouterr().out.strip().split("\t")
    assert handoff_id.startswith("HOF-")
    assert len(revision_sha) == 64

    assert q_cli.main(["handoff", "list", "--json"]) == 2
    missing_selector = capsys.readouterr()
    assert missing_selector.out == ""
    assert "repository-wide context was not returned" in missing_selector.err
    assert q_cli.main(["handoff", "list", "--lane", "release", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["items"][0]["id"] == handoff_id

    assert q_cli.main(["handoff", "read", handoff_id, "--json"]) == 0
    resumed_text = capsys.readouterr().out
    resumed = json.loads(resumed_text)
    assert resumed["handoff"]["verified_completed_summary"] == (
        "The source request exists; no gate is claimed complete."
    )
    assert resumed["freshness"]["store"] == "current"
    assert resumed["size"]["bytes"] == len(resumed_text.encode("utf-8"))
    assert resumed["size"]["estimated_tokens"] <= 3000
    assert resumed["size"]["bytes"] <= 16 * 1024
    assert "Sensitive full body marker" not in resumed_text

    assert q_cli.main(["refs", "resolve", handoff_id, "--json"]) == 0
    resolution = json.loads(capsys.readouterr().out)["resolutions"][0]
    assert resolution["authority_class"] == "context_only"
    assert "does not dispatch" in resolution["warnings"][0]

    contract = " ".join(
        (PROJECT_ROOT / "docs" / "domains" / "handoffs.md")
        .read_text(encoding="utf-8")
        .split()
    )
    assert "It is not a transcript summary, a new request" in contract
    assert "missing or invalid selector never widens into a repository dump" in contract
    assert "does not dispatch an agent" in contract


def test_decision_hook_returns_complete_empty_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    monkeypatch.setattr(
        q_cli.sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "schema": "agent-mesh.decision-hook-request.v1",
                    "boundary": "write",
                    "paths": ["src/example.py"],
                }
            )
        ),
    )

    assert q_cli.main(["decisions", "hook"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "agent-mesh.decision-context.v1"
    assert result["privacy_class"] == "project_private"
    assert result["context_status"] == "complete"
    assert result["complete"] is True
    assert result["request"] == {"boundary": "write", "paths": ["src/example.py"]}
    assert result["decisions"] == []

    assert q_cli.main(["decisions", "preflight", "--path", "src/example.py", "--digest"]) == 0
    digest = capsys.readouterr().out
    assert "Agent Mesh decision digest" in digest
    assert "No applicable decisions." in digest


def test_context_budget_is_report_only_and_machine_readable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    (tmp_path / "AGENTS.md").write_text("# Instructions\n", encoding="utf-8")
    before = (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes()

    assert mail_cli.main(["doctor", "--context-budget", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "agent-mesh.context-budget.v1"
    assert report["privacy_class"] == "project_private"
    assert report["projects"][0]["sources"][0]["path"] == "AGENTS.md"
    assert report["projects"][0]["hook_outputs"][0]["kind"] == "decision_digest_sample"
    assert (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes() == before


def test_structured_decision_invariants_are_bounded_private_and_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    created = workbench.create_decision(
        tmp_path,
        human_id="D011",
        title="Keep public invariant retrieval bounded",
        tier="architecture_contract",
        owner="human",
        applicability_scope="paths",
        affected_code_globs=["src/**/*.py"],
        required_checks=["public-invariant-contract"],
        verification=["python -m pytest tests/public/test_public_contract.py"],
        invariants=[
            {
                "invariant_id": "bounded-current-rules",
                "rule": "Current Rules returns only the explicitly selected scope.",
                "pinned_by": [
                    {"kind": "required_check", "check": "public-invariant-contract"}
                ],
            }
        ],
        actor="human",
    )
    assert created["decision"]["complete_for_acceptance"] is True
    before = (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes()

    assert (
        q_cli.main(
            [
                "decisions",
                "rules",
                "--path",
                "src/example.py",
                "--include-proposed",
                "--json",
            ]
        )
        == 0
    )
    projection = json.loads(capsys.readouterr().out)
    assert projection["schema"] == "agent-mesh.decision-invariant-projection.v1"
    assert projection["complete"] is True
    assert projection["repository"]["privacy_class"] == "project_private"
    assert projection["items"][0]["status"] == "proposed"
    assert projection["items"][0]["effective_enforcement"] == "none"
    assert projection["items"][0]["logical_identity"] == {
        "decision_human_id": "D011",
        "invariant_id": "bounded-current-rules",
    }
    assert (tmp_path / ".agent-mesh" / "events.jsonl").read_bytes() == before

    contract = " ".join(
        (PROJECT_ROOT / "docs" / "domains" / "decision-invariants.md")
        .read_text(encoding="utf-8")
        .split()
    )
    privacy = " ".join(
        (PROJECT_ROOT / "docs" / "privacy.md").read_text(encoding="utf-8").split()
    )
    assert "not an independent authority object" in contract
    assert "Exit `0` is the only consumable result" in contract
    assert "--include-proposed" in contract and "non-enforcing" in contract
    assert "agent-mesh.decision-verification.v1" in contract
    assert "network_policy=\"deny\"" in contract
    assert "Structured decision invariants" in privacy
    assert "generated compatibility file follows" in privacy


def test_patch_upgrade_bootstraps_instances_and_persists_import_aware_adoption(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert (
        mail_cli.main(
            [
                "init",
                "--participants",
                "human,agent",
                "--human-approvers",
                "human",
                "--default-sender",
                "agent",
                "--default-recipient",
                "human",
                "--no-register",
            ]
        )
        == 0
    )
    capsys.readouterr()
    (tmp_path / "CLAUDE.md").write_text("# Runtime instructions\n\n@AGENTS.md\n", encoding="utf-8")
    assert mail_cli.main(["adopt", "--repo", "."]) == 0
    capsys.readouterr()
    assert load_config(tmp_path).adoption.contract_targets == ("agents",)

    for handle in ("agent-first", "agent-second"):
        assert (
            mail_cli.main(
                [
                    "instance",
                    "register",
                    "--participant",
                    "agent",
                    "--provider",
                    "local",
                    "--handle",
                    handle,
                    "--actor",
                    "agent",
                ]
            )
            == 0
        )
        capsys.readouterr()

    assert mail_cli.main(["doctor"]) == 0
    assert "contract targets: agents (persisted)" in capsys.readouterr().out
    assert (
        mail_cli.main(
            ["request", "--from", "agent", "--to", "human", "Unbound", "must fail"]
        )
        == 2
    )
    assert "AGENT_INSTANCE_REQUIRED" in capsys.readouterr().err


def test_context_bootstrap_zero_hook_baseline_is_complete_and_truthful(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert mail_cli.main(["adopt", "--repo", ".", "--target", "agents"]) == 0
    capsys.readouterr()

    assert q_cli.main(["context", "bootstrap"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "agent-mesh.context-bootstrap.v1"
    assert result["context_status"] == "complete"
    assert result["complete"] is True
    assert result["freshness"]["cursor"]["event_seq"] == 0
    assert result["managed_contract"]["body_sha256"]
    assert result["context_delivery"]["health_independent"] is True
    assert {
        item["state"]
        for item in result["context_delivery"]["report"]["capabilities"]
    } == {"unreported"}


def test_published_context_delivery_fixtures_remain_schema_only() -> None:
    fixture_root = PROJECT_ROOT / "examples" / "context-delivery"
    for name in ("claude.json", "codex-hermes.json", "generic-local.json"):
        delivery = load_lifecycle_mapping(fixture_root / name)
        assert delivery["verification"]["verification_scope"] == "schema_fixture"
        assert delivery["verification"]["capabilities"] == []
        assert all(
            item["state"] != "verified" for item in delivery["report"]["capabilities"]
        )


def test_builtin_context_mapping_is_available_without_checkout_example_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert q_cli.main(["context", "bootstrap", "--builtin-mapping", "generic-local"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["context_delivery"]["fixture"]["runtime_family"] == "generic-local"
    assert result["context_delivery"]["verification"]["capabilities"] == []
    assert result["protocols"] == []
    assert result["protocol_discovery"] == {
        "included": False,
        "count": 14,
        "argv": ["agent-q", "context", "bootstrap", "--full"],
    }
    assert (
        q_cli.main(
            ["context", "bootstrap", "--builtin-mapping", "generic-local", "--full"]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert len(result["protocols"]) == 14
    assert {"checkpoint_save", "checkpoint_resume", "human_action_context", "agent_rulings", "decision_rules"} <= {item["protocol_id"] for item in result["protocols"]}


def test_reference_resolution_returns_canonical_title_status_and_revision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "decision",
                "propose",
                "--id",
                "D010",
                "--title",
                "Resolve canonical references",
                "--tier",
                "note",
                "--decision",
                "Retrieve this exact decision text instead of a static gloss.",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert q_cli.main(["refs", "resolve", "D010", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "agent-mesh.reference-context.v1"
    assert result["repository"]["read_model"] == "in_memory"
    assert result["resolutions"][0]["canonical_id"] == "D010"
    assert result["resolutions"][0]["title"] == "Resolve canonical references"
    assert result["resolutions"][0]["status"] == "proposed"
    assert result["resolutions"][0]["revision_sha256"]
    assert result["resolutions"][0]["canonical_text"] == (
        "Retrieve this exact decision text instead of a static gloss."
    )
    assert result["resolutions"][0]["record_semantics"] == "decision_lifecycle"
    assert result["resolutions"][0]["authority_class"] == "proposal"

    assert (
        mail_cli.main(
            [
                "backlog",
                "create",
                "--title",
                "Correct a stale filing",
                "--summary",
                "The original premise.",
                "--status",
                "closed",
                "--disposition",
                "corrected",
                "--notes",
                "The verified outcome supersedes the premise.",
            ]
        )
        == 0
    )
    backlog_id = capsys.readouterr().out.strip().splitlines()[-1].removeprefix("created ")
    assert q_cli.main(["refs", "resolve", backlog_id, "--json"]) == 0
    backlog = json.loads(capsys.readouterr().out)["resolutions"][0]
    assert backlog["record_semantics"] == "work_item_history"
    assert backlog["authority_class"] == "non_normative"
    assert backlog["canonical_text"] == "The verified outcome supersedes the premise."
    assert backlog["canonical_text_field"] == "notes"
    assert backlog["work_item_fields"]["summary"]["text"] == "The original premise."


def test_changed_path_decision_check_is_complete_advisory_and_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=tmp_path, check=True)
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "decision",
                "propose",
                "--id",
                "D010",
                "--title",
                "Repository change context",
                "--tier",
                "note",
                "--scope",
                "repository",
            ]
        )
        == 0
    )
    monkeypatch.setattr(mail_cli.sys, "stdin", _InteractiveInput("ACCEPT D010\n"))
    assert (
        mail_cli.main(
            [
                "decision",
                "accept",
                "D010",
                "--by",
                "human",
                "--notes",
                "Approved for public changed-path coverage.",
            ]
        )
        == 0
    )
    source = tmp_path / "src"
    source.mkdir()
    example = source / "example.py"
    example.write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/example.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "seed"], cwd=tmp_path, check=True)
    example.write_text("VALUE = 2\n", encoding="utf-8")
    capsys.readouterr()
    config = load_config(tmp_path)
    before = (config.events_path.read_bytes(), config.db_path.read_bytes())

    assert mail_cli.main(["check", "decisions", "--mode", "worktree", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)

    assert result["complete"] is True
    assert result["context_status"] == "complete"
    assert result["request"]["paths"] == ["src/example.py"]
    assert result["decisions"][0]["id"] == "D010"
    assert result["decisions"][0]["matches"][0]["change_kind"] == "modified"
    assert result["decisions"][0]["evaluation_status"] == "not_run"
    assert result["decisions"][0]["would_block"] is None
    assert before == (config.events_path.read_bytes(), config.db_path.read_bytes())


def test_hash_chain_detects_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert mail_cli.main(["request", "--to", "agent", "Integrity check", "Append one event."]) == 0
    capsys.readouterr()
    events_path = load_config(tmp_path).events_path

    clean = verify_chain(events_path)
    assert clean.ok and clean.verified == 1

    data = events_path.read_text(encoding="utf-8")
    events_path.write_text(
        data.replace('"prev_event_hash":"' + "0" * 64, '"prev_event_hash":"' + "1" * 64, 1),
        encoding="utf-8",
    )
    tampered = verify_chain(events_path)
    assert not tampered.ok
    assert tampered.error is not None
    assert "prev_event_hash mismatch" in tampered.error


def test_invalid_decision_transition_never_reaches_the_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_project(tmp_path, monkeypatch, capsys)
    assert (
        mail_cli.main(
            [
                "decision",
                "propose",
                "--id",
                "D001",
                "--title",
                "Keep approval explicit",
                "--tier",
                "note",
                "--decision",
                "Only a proposed decision may be rejected.",
            ]
        )
        == 0
    )
    capsys.readouterr()
    config = load_config(tmp_path)
    proposal = list(read_event_records(config.events_path))[0]
    decision_id = str(proposal["entity_id"])
    before = config.events_path.read_bytes()

    with pytest.raises(DecisionStopLine) as stopped:
        append_event(
            config.events_path,
            Event(
                event_id=generate_event_id(),
                actor="human",
                kind="decision_retired",
                entity_id=decision_id,
                thread_id=decision_id,
                payload={"decision_id": decision_id, "reason": "Invalid while proposed"},
            ),
        )

    assert stopped.value.code == DECISION_TRANSITION_INVALID
    assert config.events_path.read_bytes() == before
    assert q_cli.main(["decisions", "diagnose"]) == 0
    assert "decision replay: OK (1 events)" in capsys.readouterr().out


def test_privacy_defaults_and_git_shared_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    local_project = tmp_path / "local"
    local_project.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=local_project, check=True)
    _init_project(local_project, monkeypatch, capsys)
    local_policy = (local_project / ".agent-mesh" / ".gitignore").read_text(encoding="utf-8")
    assert local_policy.rstrip().endswith("*")
    assert _untracked(local_project) == []

    shared_project = tmp_path / "shared"
    shared_project.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=shared_project, check=True)
    monkeypatch.chdir(shared_project)
    assert (
        mail_cli.main(
            [
                "init",
                "--participants",
                "human,agent",
                "--human-approvers",
                "human",
                "--state-sharing",
                "git-shared",
                "--no-register",
            ]
        )
        == 0
    )
    capsys.readouterr()
    agent_dir = shared_project / ".agent-mesh"
    (agent_dir / "attachments").mkdir()
    (agent_dir / "attachments" / "private.txt").write_text("local attachment", encoding="utf-8")
    policy = (agent_dir / ".gitignore").read_text(encoding="utf-8")
    assert "!config.toml" in policy
    assert "!events.jsonl" in policy
    assert "!bodies/**" in policy
    assert "attachments" not in policy
    assert _untracked(shared_project) == [
        ".agent-mesh/.gitignore",
        ".agent-mesh/config.toml",
        ".agent-mesh/events.jsonl",
    ]

    lifecycle = (PROJECT_ROOT / "docs/privacy-lifecycle.md").read_text(encoding="utf-8")
    normalized_lifecycle = " ".join(lifecycle.split())
    assert "It does not add a delete, history-rewrite" in normalized_lifecycle
    assert "A tombstone changes ordinary retrieval eligibility" in normalized_lifecycle
    assert "no supported emergency canonical-redaction path" in normalized_lifecycle
    assert "Agent Mesh never uploads or sends the bundle automatically" in normalized_lifecycle
    assert "Development provenance: this contract is tracked by decision `D008`" in (
        normalized_lifecycle
    )
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    normalized_readme = " ".join(readme.split())
    assert (
        "no automatic redaction, deletion, retention enforcement, or privacy-reviewed export command"
        in normalized_readme
    )
    assert "Do not record credentials or unnecessary personal information." in normalized_readme
    assert "Unregistration removes machine-local Workbench information" in normalized_readme
    assert "projects unregister` CLI has no non-interactive bypass" in normalized_readme
    assert "agents must not invoke lower-level registry writers" in normalized_readme
    assert "The OS account remains the security boundary" in normalized_readme

    runtime_contract = (PROJECT_ROOT / "docs/runtime-adapter-contract.md").read_text(
        encoding="utf-8"
    )
    normalized_runtime = " ".join(runtime_contract.split())
    assert "does not depend on a runtime adapter for ordinary coordination" in normalized_runtime
    assert "Agent Mesh owns, ships, tests, documents, and supports" in normalized_runtime
    assert "Official built-in Claude, Gemini, Cursor, or other launch" in normalized_runtime
    assert "Not implemented" in normalized_runtime
    assert "project-trusted, not official provider support" in normalized_runtime
    assert "does not generalize exact continuity" in normalized_runtime

    local_driver = (PROJECT_ROOT / "docs/local-runtime-drivers.md").read_text(encoding="utf-8")
    normalized_local = " ".join(local_driver.split())
    assert "agent-mesh.runtime-driver.v1" in normalized_local
    assert "does not permit exact provider continuity" in normalized_local
    assert "cannot use or shadow a built-in ID" in normalized_local
    assert "Digest matching is drift detection" in normalized_local
    assert "not a transitive dependency lock" in normalized_local
    assert "direct `build_launch()` surface fails closed" in normalized_local
    assert "does not become an officially supported driver" in normalized_local
    assert "privacy and canonical-content trust boundary" in normalized_local
    assert "drivers check` cannot certify them" in normalized_local
    assert "local code can mutate project files" in normalized_local


def test_supervised_workbench_restart_public_contract_is_bounded_and_truthful() -> None:
    readme = " ".join((PROJECT_ROOT / "README.md").read_text(encoding="utf-8").split())
    adoption = " ".join(
        (PROJECT_ROOT / "docs" / "adoption.md").read_text(encoding="utf-8").split()
    )
    changelog = " ".join((PROJECT_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split())

    assert "one authenticated, zero-input self-retirement request" in changelog
    assert "runner exit code 75" in readme
    assert "bounded health polling act as an on-demand relaunch signal" in readme
    assert "service repair" in readme
    assert "drains already-admitted POSTs for at most ten seconds" in readme
    assert "A pre-endpoint, offline, broken, uninstalled, manual" in readme
    assert "supervisor recovery after exit `75` was verified on macOS" in readme
    assert "Recovery on Linux remains unverified" in readme
    assert "Windows can render a Task Scheduler definition" in readme
    assert (
        "Service activation refuses before changing files or invoking Task Scheduler" in readme
    )
    assert "polls health at most 45 times over 90 seconds" in adoption
    assert "does not retry an indeterminate POST" in adoption
    assert "Installed-supervisor recovery after exit `75` was verified on macOS" in adoption
    assert "Recovery on Linux remains unverified" in adoption
    assert "activation refuses before changing files or invoking Task Scheduler" in adoption
    assert "Reopening the unmarked bookmark is a new direct user action" in adoption


def test_durable_dispatch_and_review_assurance_public_contract_is_published() -> None:
    dispatch = " ".join(
        (PROJECT_ROOT / "docs" / "dispatch-contract.md").read_text(encoding="utf-8").split()
    )
    assurance = " ".join(
        (PROJECT_ROOT / "docs" / "review-assurance-contract.md")
        .read_text(encoding="utf-8")
        .split()
    )
    adoption = " ".join(
        (PROJECT_ROOT / "docs" / "adoption.md").read_text(encoding="utf-8").split()
    )
    assert "A REQ remains the durable work request" in dispatch
    assert "does not claim to intercept every subagent" in dispatch
    assert "A retry creates a new attempt against the same policy" in dispatch
    assert "Help text alone is declaration evidence" in dispatch
    assert "does not copy, publish, export, or grant access" in dispatch
    assert "request prose and a digest written by the reviewer are not binding authority" in (
        assurance.lower()
    )
    assert "agent-q dispatches gate --policy dpol_... --json" in assurance
    assert "Keep the REQ as the concise contract and the RES as the concise material outcome" in (
        adoption
    )


def _untracked(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=root,
        check=True,
        text=True,
        capture_output=True,
    )
    return result.stdout.splitlines()
