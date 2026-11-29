"""Claim-discipline checks for README.md (F3).

Pins the narrow-positioning rules: the opening paragraph never calls
agentspm "first", "only" (outside "read-only") or a "platform"; the three
required sections exist; the market table carries its as-of date so it is
re-synchronized before a release instead of silently aging.
"""

from __future__ import annotations

import re

from .conftest import REPO_ROOT

README = REPO_ROOT / "README.md"


def _intro_paragraph(text: str) -> str:
    # Everything between the H1 line and the next heading/blockquote.
    lines = text.splitlines()
    assert lines[0].startswith("# ")
    intro: list[str] = []
    for line in lines[1:]:
        if line.startswith(("#", ">")):
            break
        intro.append(line)
    paragraph = "\n".join(intro).strip()
    assert paragraph, "README must open with an intro paragraph"
    return paragraph


def test_intro_makes_no_superlative_or_platform_claim() -> None:
    intro = _intro_paragraph(README.read_text(encoding="utf-8"))
    # "read-only" is the product's nature, not a superlative — mask it first.
    masked = intro.replace("read-only", "read-***")
    for word in ("first", "only", "platform"):
        assert not re.search(
            rf"\b{word}\b", masked, re.IGNORECASE
        ), f"intro paragraph must not claim {word!r}: {intro!r}"


def test_intro_does_not_lead_with_the_spm_category_label() -> None:
    intro = _intro_paragraph(README.read_text(encoding="utf-8"))
    assert "AI-SPM" not in intro
    assert "Agent-SPM" not in intro


def test_required_sections_exist() -> None:
    text = README.read_text(encoding="utf-8")
    for heading in (
        "## How this relates to other tools",
        "## What agentspm does not see",
        "## How this was built",
    ):
        assert heading in text, f"missing README section: {heading}"


def test_market_table_carries_its_as_of_date() -> None:
    text = README.read_text(encoding="utf-8")
    section = text.split("## How this relates to other tools", 1)[1]
    comment = re.search(r"<!--(.*?)-->", section, re.DOTALL)
    assert comment is not None, "market section needs its as-of HTML comment"
    assert re.search(r"\d{4}-\d{2}-\d{2}", comment.group(1)), (
        "the as-of comment must carry a date"
    )
    assert "market map" in comment.group(1)


def test_how_built_links_the_changelog() -> None:
    text = README.read_text(encoding="utf-8")
    section = text.split("## How this was built", 1)[1].split("\n## ", 1)[0]
    assert "CHANGELOG.md" in section
