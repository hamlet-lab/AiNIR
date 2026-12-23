"""Signed, hash-chained receipts for shell decisions and box runs.

Two kinds share one log:

* a **decision receipt** holds the command, everything the verdict rested on
  (facts, policy, contract hash) and the assessment, so ``replay`` can decide
  it again and compare;
* a **run receipt** says that an isolated command did run in the box, with
  which limits, and how it ended.

Decision receipts contain the command as typed.  Keep the folder private.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Mapping

from ..canonical import canonical_json, sha256_json
from ..contracts import (
    SHELL_DECISION_RECEIPT_CONTRACT,
    SHELL_DECISION_RECEIPT_KIND,
    SHELL_RUN_RECEIPT_CONTRACT,
    SHELL_RUN_RECEIPT_KIND,
)
from ..filelock import exclusive_lock, read_last_line
from ..signing import SigningKey, sign_digest, verify_signature_block

LOG_NAME = "shell_receipts.jsonl"
_COMMON = {"kind", "version", "receipt_id", "sequence", "issued_at", "previous_receipt_sha256", "production_runtime_ready", "receipt_sha256", "signature"}
_DECISION_KEYS = frozenset(_COMMON | {"request", "gate_config", "policy", "facts", "assessment"})
_RUN_KEYS = frozenset(_COMMON | {"decision_receipt_id", "decision_receipt_sha256", "box", "outcome"})
RUN_STATUSES = frozenset({"finished", "not_started"})


class ShellReceiptError(ValueError):
    """The log cannot be read or extended safely."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _body_hash(receipt: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in receipt.items() if key not in ("receipt_sha256", "signature")})


def _receipt_id(kind: str, body: Mapping[str, Any]) -> str:
    prefix = "ainir.shell.receipt." if kind == SHELL_DECISION_RECEIPT_KIND else "ainir.shell.run."
    digest = sha256_json({key: value for key, value in body.items() if key not in ("receipt_id", "receipt_sha256", "signature")})
    return prefix + digest.removeprefix("sha256:")[:20]


class ShellReceiptLog:
    def __init__(self, directory: str | Path, key: SigningKey) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = self.directory / LOG_NAME
        self.key = key

    def append_decision(self, **fields: Any) -> dict[str, Any]:
        return self._append(SHELL_DECISION_RECEIPT_KIND, SHELL_DECISION_RECEIPT_CONTRACT, fields)

    def append_run(self, **fields: Any) -> dict[str, Any]:
        return self._append(SHELL_RUN_RECEIPT_KIND, SHELL_RUN_RECEIPT_CONTRACT, fields)

    def _append(self, kind: str, version: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        with exclusive_lock(self.directory / (LOG_NAME + ".lock")):
            sequence, previous = 0, None
            last = read_last_line(self.path)
            if last is not None:
                try:
                    tail = json.loads(last)
                    sequence, previous = int(tail["sequence"]), str(tail["receipt_sha256"])
                    intact = _body_hash(tail) == previous
                except (ValueError, KeyError, TypeError):
                    intact = False
                if not intact:
                    raise ShellReceiptError(f"the last receipt in {self.path} is damaged")
            receipt: dict[str, Any] = {
                "kind": kind, "version": version, "sequence": sequence + 1, "issued_at": _now(),
                **json.loads(canonical_json(dict(fields))),
                "previous_receipt_sha256": previous, "production_runtime_ready": False,
            }
            receipt["receipt_id"] = _receipt_id(kind, receipt)
            receipt["receipt_sha256"] = _body_hash(receipt)
            receipt["signature"] = sign_digest(self.key, artifact_kind=kind, digest=receipt["receipt_sha256"])
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (canonical_json(receipt) + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            return receipt


def load_receipts(path: str | Path) -> list[Any]:
    source = Path(path)
    source = source / LOG_NAME if source.is_dir() else source
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ShellReceiptError(f"cannot read {source}: {exc}") from exc
    receipts: list[Any] = []
    for line in lines:
        if line.strip():
            try:
                receipts.append(json.loads(line))
            except ValueError:
                receipts.append(None)
    return receipts


def verify_receipt(receipt: Any, *, trusted_keys: set[str] | None) -> list[str]:
    """What is wrong with one receipt on its own."""

    if not isinstance(receipt, Mapping):
        return ["it is not a JSON object"]
    kind = receipt.get("kind")
    expected = {
        SHELL_DECISION_RECEIPT_KIND: (SHELL_DECISION_RECEIPT_CONTRACT, _DECISION_KEYS),
        SHELL_RUN_RECEIPT_KIND: (SHELL_RUN_RECEIPT_CONTRACT, _RUN_KEYS),
    }.get(str(kind))
    if expected is None or receipt.get("version") != expected[0]:
        return ["it is not an AiNIR shell receipt"]
    problems: list[str] = []
    if set(receipt) != expected[1]:
        problems.append(f"fields differ from the contract: {sorted(set(receipt) ^ expected[1])}")
        return problems
    digest = _body_hash(receipt)
    if digest != receipt["receipt_sha256"]:
        problems.append("its content was changed after it was written")
    if _receipt_id(str(kind), receipt) != receipt["receipt_id"]:
        problems.append("its id does not match its content")
    checked = verify_signature_block(receipt["signature"], artifact_kind=str(kind), digest=digest, trusted_keys=trusted_keys)
    if checked["status"] != "valid":
        problems.append(f"signature: {checked['reason']}")
    if kind == SHELL_DECISION_RECEIPT_KIND:
        assessment = receipt["assessment"]
        body = {key: value for key, value in assessment.items() if key != "assessment_sha256"} if isinstance(assessment, Mapping) else {}
        if not body or sha256_json(body) != assessment.get("assessment_sha256"):
            problems.append("its assessment fails its own hash")
    elif receipt["outcome"].get("status") not in RUN_STATUSES:
        problems.append("its outcome is not one the contract knows")
    return problems


def verify_log(path: str | Path, *, trusted_keys: set[str] | None = None, trusted_approvers: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Every receipt, the chain between them, and every box run against the
    decision and the approval that allowed it."""

    from .reviews import verify_approval

    failures: list[dict[str, Any]] = []
    counts = {"passed": 0, "isolated": 0, "refused": 0}
    runs = 0
    signers: set[str] = set()
    decisions: dict[str, Mapping[str, Any]] = {}
    ran: set[str] = set()
    previous: str | None = None
    receipts = load_receipts(path)

    def fail(index: int, receipt: Any, detail: str) -> None:
        failures.append({"index": index, "receipt_id": receipt.get("receipt_id") if isinstance(receipt, Mapping) else None, "detail": detail})

    for index, receipt in enumerate(receipts):
        problems = verify_receipt(receipt, trusted_keys=trusted_keys)
        for problem in problems:
            fail(index, receipt, problem)
        if not isinstance(receipt, Mapping) or "receipt_sha256" not in receipt:
            previous = None
            continue
        if receipt.get("sequence") != index + 1 or receipt.get("previous_receipt_sha256") != previous:
            fail(index, receipt, "the chain is broken here: a receipt was removed, added or moved")
        previous = receipt["receipt_sha256"]
        if problems:
            continue
        signers.add(str(receipt["signature"]["key_id"]))
        if receipt["kind"] == SHELL_DECISION_RECEIPT_KIND:
            verdict = str(receipt["assessment"]["verdict"])
            counts[verdict] = counts.get(verdict, 0) + 1
            decisions[receipt["receipt_id"]] = receipt
            continue
        runs += 1
        decision = decisions.get(str(receipt["decision_receipt_id"]))
        if decision is None or decision["receipt_sha256"] != receipt["decision_receipt_sha256"]:
            fail(index, receipt, "no earlier decision in this log allowed this run")
            continue
        if decision["assessment"]["verdict"] != "isolated":
            fail(index, receipt, "the decision was not to run this in the box")
        if receipt["decision_receipt_id"] in ran:
            fail(index, receipt, "one decision was used for two runs")
        ran.add(receipt["decision_receipt_id"])
        allowed = decision["assessment"]["box"]
        if receipt["box"] != allowed:
            fail(index, receipt, "the box had other limits than the decision gave it")
        for skill in (allowed or {}).get("skills", []):
            record = next((value["approval"] for key, value in decision["facts"].items() if key.startswith("skill ") and value.get("tree_sha256") == skill["tree_sha256"]), None)
            problem = verify_approval(record, trusted_approvers)
            if problem or record["tree_sha256"] != skill["tree_sha256"] or record["record_sha256"] != skill["approval_sha256"]:
                fail(index, receipt, f"skill code ran without a valid review: {problem or 'the review is for other content'}")
    if not receipts:
        failures.append({"index": None, "receipt_id": None, "detail": "the log is empty"})
    return {
        "overall_status": "failed" if failures else "passed",
        "receipts": len(receipts),
        "decisions": counts,
        "box_runs": runs,
        "signer_key_ids": sorted(signers),
        "failures": failures,
    }


def replay_log(path: str | Path) -> dict[str, Any]:
    """Decide every recorded command again from its recorded facts."""

    from .assess import assess
    from .contracts import bundled_contracts, contracts_sha256
    from .facts import MissingFact, RecordedFacts

    contracts = bundled_contracts()
    current = contracts_sha256(contracts)
    results = {"same": 0, "different": 0, "other_contracts": 0}
    failures: list[dict[str, Any]] = []
    for receipt in load_receipts(path):
        if not isinstance(receipt, Mapping) or receipt.get("kind") != SHELL_DECISION_RECEIPT_KIND:
            continue
        recorded = receipt["assessment"]
        if recorded.get("contracts_sha256") != current:
            results["other_contracts"] += 1
            continue
        try:
            again = assess(receipt["request"], policy=receipt["policy"], contracts=contracts, facts=RecordedFacts(receipt["facts"]))
            same = again == recorded
        except MissingFact:
            same = False
        results["same" if same else "different"] += 1
        if not same:
            failures.append({"receipt_id": receipt.get("receipt_id"), "detail": "the same facts give another verdict"})
    return {"overall_status": "failed" if failures or not any(results.values()) else "passed", **results, "failures": failures}


__all__ = ["LOG_NAME", "ShellReceiptError", "ShellReceiptLog", "load_receipts", "replay_log", "verify_log", "verify_receipt"]
