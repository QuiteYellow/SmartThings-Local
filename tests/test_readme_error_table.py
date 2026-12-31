"""The README's error table lists every classified error, with its code.

Five errors were added without a row before 0.1.32, so the table and
`smartthings_local/errors.py` are compared here.
"""

import re
from pathlib import Path

from smartthings_local import errors

_README = Path(__file__).resolve().parents[1] / "README.md"
_ROW = re.compile(r"^\| `(\w+)` \| `(\w+)` \| `(\w+)` \|$", re.MULTILINE)


def test_the_table_lists_every_error_with_its_code_and_builtin():
    text = _README.read_text(encoding="utf-8")
    table = text.split("| Error | Stable code | Compatible built-in |", 1)[1]
    table = table.split("\n\n", 1)[0]
    rows = {name: (code, base) for name, code, base in _ROW.findall(table)}

    classes = {
        name: getattr(errors, name)
        for name in errors.__all__
        if name != "SmartThingsLocalError"
    }
    assert set(rows) == set(classes)
    for name, cls in classes.items():
        code, base = rows[name]
        builtin = next(
            parent.__name__
            for parent in cls.__mro__
            if parent.__module__ == "builtins"
        )
        assert (code, base) == (cls.code, builtin), name
