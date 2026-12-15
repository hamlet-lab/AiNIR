
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ainir.conformance_suites.private_trial import _is_within, _safe_trial_temp_parent, _scan_ci, _scan_doc_commands, _scan_packaging_cleanliness, _scan_status_claims, ROOT


def test_private_trial_static_packaging_cleanliness():
    root = Path(__file__).resolve().parents[1]
    result = _scan_packaging_cleanliness(root)
    assert result["status"] == "passed", result


def test_private_trial_static_status_claims():
    root = Path(__file__).resolve().parents[1]
    result = _scan_status_claims(root)
    assert result["status"] == "passed", result


def test_private_trial_doc_commands_use_tmp_outputs():
    root = Path(__file__).resolve().parents[1]
    result = _scan_doc_commands(root)
    assert result["status"] == "passed", result


def test_private_trial_ci_uses_private_trial_gate():
    root = Path(__file__).resolve().parents[1]
    result = _scan_ci(root)
    assert result["status"] == "passed", result


def test_private_trial_ci_accepts_locked_editable_install_with_constraints(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        """name: test
jobs:
  test:
    steps:
      - run: |
          python -m pip install --editable=.[dev] --constraint=requirements.lock.txt
          python -m pytest -q -p no:cacheprovider
          python -m ainir conformance release-candidate --mode quick-integrity
""",
        encoding="utf-8",
    )
    result = _scan_ci(tmp_path)
    assert result["status"] == "passed", result


def test_private_trial_ci_rejects_quick_gate_without_full_pytest(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        """name: test
jobs:
  test:
    steps:
      - run: |
          python -m pip install -c requirements.lock.txt -e ".[dev]"
          python -m ainir conformance release-candidate --mode quick-integrity
""",
        encoding="utf-8",
    )
    result = _scan_ci(tmp_path)
    assert result["status"] == "failed", result
    assert "ci_missing_full_pytest_gate" in result["findings"]

def test_private_trial_copy_temp_parent_is_outside_repo(monkeypatch, tmp_path):
    repo_local_temp = ROOT / '.codex_tmp'
    repo_local_temp.mkdir(exist_ok=True)
    monkeypatch.setattr(tempfile, 'gettempdir', lambda: str(repo_local_temp))
    parent = _safe_trial_temp_parent()
    assert not _is_within(parent, ROOT)


def test_private_trial_local_temp_patterns_are_ignored(tmp_path):
    root = Path(__file__).resolve().parents[1]
    local_temp = root / '.codex_tmp'
    local_temp.mkdir(exist_ok=True)
    try:
        result = _scan_packaging_cleanliness(root)
        assert result['status'] == 'passed', result
    finally:
        try:
            local_temp.rmdir()
        except OSError:
            pass
