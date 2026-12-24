"""Check each dependency floor against the rule in BEHAVIOUR.md, "Dependencies".

For each `name>=version` in pyproject.toml's dependencies, this reads the
package's releases from PyPI, takes the most recently released final release
below the floor, and fails if it is less than two years old. A backport can
have a lower version number and a later date, so the date decides. Age only grows, so a
floor that passes once keeps passing. The publish workflow runs this on every
release tag as a warning: it never blocks a release.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
import urllib.request
from datetime import UTC, date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOW_YEARS = 2


def declared_floors(pyproject_text: str) -> dict[str, str]:
    """Return `{name: version}` for each `name>=version` dependency."""
    floors = {}
    for requirement in tomllib.loads(pyproject_text)["project"]["dependencies"]:
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)>=([0-9.]+)", requirement.strip())
        if match is None:
            raise ValueError(f"dependency without a plain >= floor: {requirement}")
        floors[match.group(1)] = match.group(2)
    return floors


def _version(text: str) -> tuple[int, ...] | None:
    """Return a final release as a tuple, or None for anything else."""
    if not re.fullmatch(r"\d+(\.\d+)*", text):
        return None
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def release_dates(pypi_json_text: str) -> dict[str, date]:
    """Return the first upload date of each final, unyanked release."""
    dates = {}
    for version, files in json.loads(pypi_json_text)["releases"].items():
        uploads = [
            datetime.fromisoformat(file["upload_time_iso_8601"]).date()
            for file in files
            if not file.get("yanked")
        ]
        if uploads and _version(version) is not None:
            dates[version] = min(uploads)
    return dates


def _years_before(day: date, years: int) -> date:
    try:
        return day.replace(year=day.year - years)
    except ValueError:  # 29 February
        return day.replace(year=day.year - years, day=28)


def check(
    name: str, floor: str, dates: dict[str, date], today: date
) -> str | None:
    """Return a problem with `floor`, or None when it keeps the rule."""
    floor_key = _version(floor)
    if floor_key is None:
        return f"{name}>={floor}: the floor is not a final release number."
    dropped = [v for v in dates if _version(v) < floor_key]
    if not dropped:
        return None
    latest = max(dropped, key=dates.__getitem__)
    if dates[latest] > _years_before(today, WINDOW_YEARS):
        return (
            f"{name}>={floor} drops {name} {latest}, released"
            f" {dates[latest].isoformat()}, less than {WINDOW_YEARS} years ago."
        )
    return None


def _get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read().decode()


def main() -> int:
    today = datetime.now(UTC).date()
    problems = []
    for name, floor in declared_floors((ROOT / "pyproject.toml").read_text()).items():
        dates = release_dates(_get(f"https://pypi.org/pypi/{name}/json"))
        problem = check(name, floor, dates, today)
        if problem is None:
            print(f"{name}>={floor}: every dropped release is over {WINDOW_YEARS} years old.")
        else:
            problems.append(problem)
            # A GitHub Actions annotation, shown on the run's summary page.
            print(f"::warning::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
