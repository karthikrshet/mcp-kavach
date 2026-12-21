"""The action's metadata stays valid for the Marketplace and in sync with the README."""

from __future__ import annotations

import re

import pytest

from .conftest import ROOT

yaml = pytest.importorskip("yaml")
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_marketplace_metadata():
    assert ACTION["name"] and ACTION["description"] and ACTION["author"]
    assert len(ACTION["description"]) <= 125, "Marketplace truncates long descriptions"
    assert ACTION["branding"] == {"icon": "shield", "color": "orange"}
    assert ACTION["runs"]["using"] == "composite"


def test_every_input_and_output_is_documented_in_the_readme():
    section = README[README.index("### GitHub Action"):README.index("### Adopting on an existing project")]
    for name in ACTION["inputs"]:
        assert f"`{name}`" in section, f"input {name} missing from the README table"
    for name in ACTION["outputs"]:
        assert f"`{name}`" in section, f"output {name} missing from the README"


def test_inputs_never_reach_a_shell_directly():
    """Script injection guard: ${{ inputs.* }} may appear in with: and env:, never inside run:."""
    for step in ACTION["runs"]["steps"]:
        run = step.get("run", "")
        assert not re.search(r"\$\{\{\s*inputs\.", run), f"step {step.get('name')} interpolates an input in run:"


def test_third_party_actions_are_pinned_to_commits():
    for step in ACTION["runs"]["steps"]:
        uses = step.get("uses")
        if uses and not uses.startswith("./"):
            assert re.search(r"@[0-9a-f]{40}$", uses), f"{uses} is not pinned to a full commit SHA"
