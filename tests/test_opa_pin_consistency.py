"""The OPA pin lives in two files; they must agree.

Found on 2026-10-27: ``.github/workflows/ci.yml`` carried ``OPA_VERSION: 1.21.2``
and ``Containerfile`` carried its own ``ARG OPA_VERSION=1.21.2``. Bumping the
workflow after trivy reported a HIGH CVE in the pinned binary did **not** change
the image, because the build never reads the workflow env — so the scan kept
failing on a vulnerability that looked fixed. Two pins for one fact drift silently;
this test is the mechanism that notices.

Stdlib only.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"
CONTAINERFILE = REPO / "Containerfile"


def _workflow_pin() -> tuple[str, str]:
    text = WORKFLOW.read_text(encoding="utf-8")
    version = re.search(r'^\s*OPA_VERSION:\s*"([^"]+)"', text, re.M)
    digest = re.search(r'^\s*OPA_SHA256:\s*"([0-9a-f]{64})"', text, re.M)
    assert version and digest, "workflow does not declare the OPA pin"
    return version.group(1), digest.group(1)


def _containerfile_pin() -> tuple[str, str]:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    version = re.search(r"^ARG OPA_VERSION=(\S+)", text, re.M)
    digest = re.search(r"^ARG OPA_SHA256=([0-9a-f]{64})", text, re.M)
    assert version and digest, "Containerfile does not declare the OPA pin"
    return version.group(1), digest.group(1)


class TestOpaPinConsistency(unittest.TestCase):
    def test_version_matches(self) -> None:
        self.assertEqual(
            _workflow_pin()[0],
            _containerfile_pin()[0],
            "OPA version differs between the workflow and the Containerfile — "
            "the image build ignores the workflow env, so one of them is a lie",
        )

    def test_sha256_matches(self) -> None:
        self.assertEqual(_workflow_pin()[1], _containerfile_pin()[1])

    def test_both_pins_were_actually_found(self) -> None:
        """Guard against the guard: unparsed pins would make the above vacuous."""
        version, digest = _workflow_pin()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(len(digest), 64)
