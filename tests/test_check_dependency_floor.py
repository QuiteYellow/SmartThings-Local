"""Offline tests for tools/check_dependency_floor.py: parsing and dates only."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from tools import check_dependency_floor as floor_check

TODAY = date(2026, 12, 24)
DATES = {
    "23.1.0": date(2023, 3, 24),
    "24.2.1": date(2024, 7, 20),
    "24.3.0": date(2024, 11, 27),
    "25.0.0": date(2025, 1, 12),
}


def test_our_pyproject_declares_a_plain_floor_for_each_dependency():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert set(floor_check.declared_floors(text)) >= {"pyOpenSSL", "cryptography"}


def test_a_dependency_without_a_plain_floor_is_refused():
    text = '[project]\ndependencies = ["cbor2~=5.6"]\n'
    with pytest.raises(ValueError, match="cbor2"):
        floor_check.declared_floors(text)


def test_release_dates_keep_final_unyanked_releases_and_their_first_upload():
    pypi = {
        "releases": {
            "24.3.0": [
                {"upload_time_iso_8601": "1999-11-28T10:00:00Z", "yanked": False},
                {"upload_time_iso_8601": "1999-11-27T10:00:00Z", "yanked": False},
            ],
            "25.0.0rc1": [{"upload_time_iso_8601": "1999-12-01T10:00:00Z"}],
            "24.0.1": [{"upload_time_iso_8601": "1999-02-01T10:00:00Z", "yanked": True}],
            "24.0.0": [],
        }
    }
    assert floor_check.release_dates(json.dumps(pypi)) == {
        "24.3.0": date(1999, 11, 27)
    }


def test_a_floor_that_drops_only_old_releases_passes():
    assert floor_check.check("pyOpenSSL", "24.3", DATES, TODAY) is None


def test_a_floor_that_drops_a_recent_release_names_it():
    # On 2026-06-01, 24.3.0 (2024-11-27) is less than two years old.
    problem = floor_check.check("pyOpenSSL", "25.0", DATES, date(2026, 6, 1))
    assert "pyOpenSSL 24.3.0" in problem
    assert "2024-11-27" in problem


def test_the_window_edge_is_two_calendar_years():
    on_the_edge = {"1.0": date(2024, 12, 24), "2.0": date(2025, 6, 1)}
    assert floor_check.check("x", "2.0", on_the_edge, TODAY) is None
    one_day_inside = {"1.0": date(2024, 12, 25), "2.0": date(2025, 6, 1)}
    assert floor_check.check("x", "2.0", one_day_inside, TODAY) is not None


def test_a_floor_at_the_oldest_release_drops_nothing():
    assert floor_check.check("pyOpenSSL", "23.1.0", DATES, TODAY) is None


def test_versions_compare_as_numbers_and_ignore_trailing_zeros():
    dates = {"5.9.0": date(2026, 1, 1), "5.10.0": date(2026, 6, 1)}
    # 5.9 is below 5.10 as numbers, though not as text, and is recent.
    assert floor_check.check("x", "5.10", dates, TODAY) is not None
    assert floor_check.check("x", "5.9.0", dates, TODAY) is None


def test_a_recent_backport_below_the_floor_is_caught():
    # 40.0.9 has a lower version than 41.0.0 but came out later, and the
    # floor drops both.
    dates = {"40.0.9": date(2026, 6, 1), "41.0.0": date(2023, 3, 1),
             "42.0.0": date(2024, 1, 1)}
    problem = floor_check.check("x", "42", dates, TODAY)
    assert "x 40.0.9" in problem
