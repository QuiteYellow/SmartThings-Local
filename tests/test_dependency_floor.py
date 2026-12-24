"""The floor CI job must install the declared dependency floors.

The job installs exact versions with --no-deps, so it tests only what it
names. If a declared `name>=version` floor differs from what the job installs,
the job tests something that no install gets.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tools.check_dependency_floor import declared_floors

ROOT = Path(__file__).resolve().parents[1]
FLOORS = declared_floors((ROOT / "pyproject.toml").read_text())


def _version(text: str) -> tuple[int, ...]:
    parts = [int(part) for part in text.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def _ci_floor_pins() -> dict[str, str]:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    return dict(re.findall(r'"([A-Za-z0-9_.-]+)==([0-9.]+)"', workflow))


@pytest.mark.parametrize("package", sorted(FLOORS))
def test_the_floor_ci_job_installs_the_declared_floor(package):
    assert _version(_ci_floor_pins()[package]) == _version(FLOORS[package])
