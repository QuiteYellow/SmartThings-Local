"""mqtt_demo/push-env.sh: the server copy, and the optional resolver.

A fake ssh on PATH runs the remote command locally, so the "server" is a temp
folder. Every value here is fake.
"""

from __future__ import annotations

import os
import pathlib
import stat
import subprocess

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "mqtt_demo" / "push-env.sh"
VALUE = "fake-value-7d2e"

FAKE_SSH = """#!/usr/bin/env bash
# Drop the host; fail the command that holds $FAKE_SSH_FAILS_ON.
shift
if [ -n "${FAKE_SSH_FAILS_ON:-}" ] && [[ "$*" == *"$FAKE_SSH_FAILS_ON"* ]]; then
  cat >/dev/null; exit 1
fi
exec bash -c "$*"
"""


@pytest.fixture
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    server = tmp_path / "server dir"  # a space, on purpose
    server.mkdir()
    dest = server / "app.env"
    dest.write_text("OLD=1\n")
    src = tmp_path / "local.env"

    def run(env_text, *args, **extra):
        src.write_text(env_text)
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", **extra}
        argv = list(args) or [str(src), "host", str(dest)]
        return subprocess.run(["bash", str(SCRIPT), *argv], env=env,
                              capture_output=True, text=True, timeout=30)

    run.dest = dest
    run.src = src
    run.leftovers = lambda: [p.name for p in server.iterdir() if ".push-env." in p.name]
    return run


def test_without_a_resolver_the_file_is_copied_as_it_is(box):
    text = "A=1\n# a comment\nB='two words'\nMQTT_DEMO_ENV_RESOLVER=\n"
    r = box(text)
    assert r.returncode == 0, r.stderr
    assert box.dest.read_text() == text
    assert stat.S_IMODE(box.dest.stat().st_mode) == 0o600
    assert box.leftovers() == []


def test_the_resolver_output_is_what_reaches_the_server(box, tmp_path):
    resolver = tmp_path / "resolver.sh"
    resolver.write_text(f"#!/usr/bin/env bash\nsed 's/REF:token/{VALUE}/'\n")
    resolver.chmod(0o755)
    r = box(f"MQTT_DEMO_ENV_RESOLVER='{resolver}'\nTOKEN=REF:token\n")
    assert r.returncode == 0, r.stderr
    assert box.dest.read_text() == f"MQTT_DEMO_ENV_RESOLVER='{resolver}'\nTOKEN={VALUE}\n"
    assert VALUE not in r.stdout + r.stderr
    assert stat.S_IMODE(box.dest.stat().st_mode) == 0o600
    assert box.leftovers() == []


@pytest.mark.parametrize("resolver", ["false", "true"], ids=["fails", "writes_nothing"])
def test_a_resolver_that_fails_leaves_the_old_file(box, resolver):
    r = box(f"MQTT_DEMO_ENV_RESOLVER={resolver}\nTOKEN=REF:token\n")
    assert r.returncode != 0
    assert "resolver" in r.stderr
    assert box.dest.read_text() == "OLD=1\n"
    assert box.leftovers() == []


def test_a_failed_write_leaves_the_old_file(box):
    r = box("A=1\n", FAKE_SSH_FAILS_ON="cat >")
    assert r.returncode != 0
    assert box.dest.read_text() == "OLD=1\n"


def test_a_relative_remote_path_is_refused(box):
    r = box("A=1\n", str(box.src), "host", "relative/app.env")
    assert r.returncode != 0 and "absolute" in r.stderr
