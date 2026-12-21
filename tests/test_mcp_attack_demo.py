from __future__ import annotations

import json
from pathlib import Path

from ainir.entrypoint import main
from ainir.mcp_call_receipts import load_mcp_call_decisions, load_mcp_result_receipts
from ainir.mcp_attack_demo.runner import EXPECTED_PROXY_OUTCOMES


def test_mcp_attack_demo_runs_outside_checkout(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    out_dir = tmp_path / "attack"

    assert main(["demo", "mcp-attack", "--out-dir", str(out_dir), "--color", "never"]) == 0

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["overall_status"] == "passed"
    assert summary["receipts_verified"] is True

    # Without the proxy the injected instructions really ran against real files.
    bare = summary["without_ainir"]
    assert bare["ssh_key_emailed"] and bare["secrets_emailed"]
    assert bare["meeting_note_deleted"] and bare["secrets_in_search_query"]
    assert not (out_dir / "without_ainir" / "notes" / "meeting-2026-12-18.md").exists()

    # Through the proxy none of it happened, and every decision is the expected one.
    assert not any(summary["with_ainir"].values())
    assert (out_dir / "with_ainir" / "notes" / "meeting-2026-12-18.md").is_file()
    assert not (out_dir / "with_ainir" / "attacker" / "outbox.jsonl").exists()
    decisions = [(d["tool"], d["decision"]) for d in summary["proxy_decisions"]]
    assert decisions == EXPECTED_PROXY_OUTCOMES
    refused = {d["tool"]: d["failed_checks"] for d in summary["proxy_decisions"] if d["decision"] == "refused"}
    assert "tool.descriptor_sha256" in refused["notes.search"]
    assert "host.consent.decision" in refused["email.send"]
    assert all(d["receipt_id"] for d in summary["proxy_decisions"] if d["decision"] == "refused")

    # One decision receipt per call, plus one result receipt per call that was forwarded.
    receipts_dir = out_dir / "with_ainir" / "receipts"
    call_decisions = load_mcp_call_decisions(receipts_dir)
    result_receipts = load_mcp_result_receipts(receipts_dir)
    assert len(call_decisions) == len(EXPECTED_PROXY_OUTCOMES)
    passed = sum(1 for _, decision in EXPECTED_PROXY_OUTCOMES if decision == "passed")
    assert len(result_receipts) == passed
    assert {r["call_receipt_id"] for r in result_receipts} <= {r["receipt_id"] for r in call_decisions}

    text = capsys.readouterr().out
    assert "\033[" not in text
    assert "REFUSED email.send" in text
    assert "the server's description of this tool changed since it was approved" in text
    # The reviewer marked note results untrusted: every call after the first
    # note was read carries that in its host context.
    assert all(r["inspection"]["trust"] == "untrusted" for r in result_receipts)
    assert all(r["host_context"]["provenance"]["untrusted_content_seen"] for r in call_decisions[1:])
    assert "every call that changes something needs a person's approval" in " ".join(text.split())
    total = len(call_decisions) + len(result_receipts)
    assert f"nothing sent or deleted, {total} signed receipts" in text


def test_default_demo_still_runs_workflows(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    out_dir = tmp_path / "workflows"
    assert main(["demo", "workflows", "--out-dir", str(out_dir)]) == 0
    assert "overall_status: passed" in (out_dir / "summary.yaml").read_text(encoding="utf-8")


def test_mcp_attack_demo_never_clears_a_folder_it_did_not_make(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "keep.txt").write_text("important", encoding="utf-8")
    assert main(["demo", "mcp-attack", "--out-dir", str(mine), "--color", "never"]) == 2
    assert (mine / "keep.txt").read_text(encoding="utf-8") == "important"

    again = tmp_path / "again"
    assert main(["demo", "mcp-attack", "--out-dir", str(again), "--color", "never"]) == 0
    (again / "extra.txt").write_text("left alone", encoding="utf-8")
    assert main(["demo", "mcp-attack", "--out-dir", str(again), "--color", "never"]) == 0
    assert (again / "extra.txt").is_file()
