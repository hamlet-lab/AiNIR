"""Location of the AiNIR source checkout that the conformance suites read.

The suites replay repository fixtures (``examples/``, ``fixtures/``,
``golden_traces.yaml``, ``negative_conformance_corpus.yaml``). Resolving them
from the package location instead of the process working directory keeps
every suite reproducible no matter where it is launched from.
"""
from __future__ import annotations

from pathlib import Path

CHECKOUT_ROOT = Path(__file__).resolve().parents[3]


def checkout_path(*parts: str) -> Path:
    """Return an absolute path inside the source checkout."""
    return CHECKOUT_ROOT.joinpath(*parts)


__all__ = ["CHECKOUT_ROOT", "checkout_path"]
