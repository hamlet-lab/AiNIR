"""The images in the README and docs must exist and must match what the code decides.

``scripts/render_images.py`` draws them from the tables checked here, so a
change in the demo or the Trust Gate fails this test until they are redrawn.
"""

from __future__ import annotations

import re
import runpy
from pathlib import Path

import pytest

from ainir.mcp_attack_demo.runner import EXPECTED_PROXY_OUTCOMES

ROOT = Path(__file__).resolve().parents[1]
IMAGES = runpy.run_path(str(ROOT / "scripts" / "render_images.py"))


def test_image_facts_match_real_runs() -> None:
    assert [call[:2] for call in IMAGES["CALLS"]] == EXPECTED_PROXY_OUTCOMES
    results = IMAGES["check_facts"]()
    assert [marks.count("failed") for marks in results] == [workflow[4] for workflow in IMAGES["WORKFLOWS"]]


def test_a_changed_outcome_stops_the_drawing(monkeypatch) -> None:
    calls = list(IMAGES["CALLS"])
    calls[0] = ("notes.search", "refused", *calls[0][2:])
    monkeypatch.setitem(IMAGES["check_facts"].__globals__, "CALLS", calls)
    with pytest.raises(SystemExit, match="update CALLS"):
        IMAGES["check_facts"]()


@pytest.mark.parametrize("page", ["README.md", "docs/mcp_proxy.md"])
def test_every_image_exists_in_both_themes_with_alt_text(page: str) -> None:
    path = ROOT / page
    text = path.read_text(encoding="utf-8")
    images = re.findall(r'<img src="([^"]+)" alt="([^"]*)"', text)
    assert images
    for source, alt in images:
        assert (path.parent / source).is_file(), source
        assert alt.strip(), source
        dark = source.replace("-light.", "-dark.")
        assert f'srcset="{dark}"' in text and (path.parent / dark).is_file(), dark


def test_the_pypi_page_has_no_relative_links() -> None:
    setup = runpy.run_path(str(ROOT / "setup.py"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    page = setup["pypi_description"](readme)
    targets = re.findall(r'(?:src|srcset)="([^"]+)"|\]\(([^)]+)\)', page)
    assert targets
    for image, link in targets:
        assert (image or link).startswith(("https://", "#")), image or link
        for base in (setup["IMAGES"], setup["PAGES"]):
            if (image or link).startswith(base):
                assert (ROOT / (image or link)[len(base):].partition("#")[0]).exists(), image or link
    assert re.findall(r"^```.*?^```", page, re.M | re.S) == re.findall(r"^```.*?^```", readme, re.M | re.S)
