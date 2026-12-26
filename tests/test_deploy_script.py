"""The archive mqtt_demo/deploy.sh ships must never carry mqtt_demo/.env.

deploy.sh ships .env on its own through push-env.sh, which writes it as mode
600. If the archive carries it too, the unpack puts the local copy over the
server's .env before push-env.sh runs, or a dangling symlink when the
checkout is a git worktree, which links .env to the primary tree. This runs
the tar command from deploy.sh itself against a tree shaped like that
checkout.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parent.parent / "mqtt_demo" / "deploy.sh"


def _tar_arguments():
    """Return the arguments of deploy.sh's `tar cz`, up to the pipe."""
    text = DEPLOY.read_text()
    match = re.search(r"tar cz((?:.|\n)*?)\|", text)
    assert match, "deploy.sh has no `tar cz ... |` command"
    return match.group(1).replace("\\\n", " ").split()


@pytest.mark.skipif(shutil.which("tar") is None, reason="needs tar")
def test_the_archive_leaves_out_the_env_file(tmp_path):
    for directory in ("smartthings_local", "mqtt_demo"):
        (tmp_path / directory).mkdir()
    (tmp_path / "smartthings_local" / "__init__.py").write_text("")
    (tmp_path / "mqtt_demo" / "bridge.py").write_text("")
    (tmp_path / "mqtt_demo" / ".env.example").write_text("KEY=placeholder\n")
    (tmp_path / "mqtt_demo" / ".env").symlink_to("/nonexistent/primary/.env")
    for name in ("README.md", ".gitignore", ".dockerignore"):
        (tmp_path / name).write_text("")

    archive = subprocess.run(
        ["tar", "cz", *_tar_arguments()],
        cwd=tmp_path, check=True, capture_output=True,
    ).stdout
    members = subprocess.run(
        ["tar", "tz"], input=archive, check=True, capture_output=True,
    ).stdout.decode().split()

    assert "mqtt_demo/.env" not in members
    assert "mqtt_demo/.env.example" in members
    assert "mqtt_demo/bridge.py" in members
