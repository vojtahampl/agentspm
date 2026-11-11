"""The wheel must carry the product core (C5/TQ-02 from the independent
revalidation): a pip-only install has no checkout, so schemas AND the policy
pack have to ship inside the package — otherwise `evaluate` dead-ends.
"""

import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

UV = shutil.which("uv") or "uv"


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory):
    out = tmp_path_factory.mktemp("wheel")
    subprocess.run(
        [UV, "build", "--wheel", "--out-dir", str(out)],
        check=True, capture_output=True, cwd=Path(__file__).resolve().parents[1],
    )
    wheels = list(out.glob("agentspm-*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


def test_wheel_ships_schemas_and_policy_pack(built_wheel):
    names = zipfile.ZipFile(built_wheel).namelist()
    rego = [n for n in names if n.endswith(".rego")]
    assert len(rego) >= 10, f"policy pack missing from wheel ({len(rego)} .rego files)"
    assert any(n.endswith("agentspm.schema.json") for n in names)
    assert any(n.endswith("capabilities.json") for n in names), \
        "capabilities.json must ship with the pack (doctor/evaluate read it)"


def test_packaged_policies_resolvable_without_checkout(built_wheel, tmp_path):
    """find_policies_dir must resolve the packaged copy from a bare install."""
    target = tmp_path / "venv"
    subprocess.run(
        [UV, "venv", str(target)], check=True, capture_output=True
    )
    subprocess.run(
        [UV, "pip", "install", "--python",
         str(target / "bin" / "python"), str(built_wheel)],
        check=True, capture_output=True,
    )
    probe = (
        "from agentspm.evaluate import find_policies_dir;"
        "p = find_policies_dir({});"
        "print((p / 'rego').is_dir())"
    )
    result = subprocess.run(
        [str(target / "bin" / "python"), "-c", probe],
        capture_output=True, text=True, cwd=tmp_path,  # cwd MIMO checkout
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True"
