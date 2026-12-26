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
# Drop the host. Fail the command that holds $FAKE_SSH_FAILS_ON without
# running it; run the one that holds $FAKE_SSH_RUNS_THEN_FAILS, then fail.
shift
if [ -n "${FAKE_SSH_FAILS_ON:-}" ] && [[ "$*" == *"$FAKE_SSH_FAILS_ON"* ]]; then
  cat >/dev/null; exit 1
fi
if [ -n "${FAKE_SSH_RUNS_THEN_FAILS:-}" ] && [[ "$*" == *"$FAKE_SSH_RUNS_THEN_FAILS"* ]]; then
  bash -c "$*"; exit 1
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
    assert box.leftovers() == []


def test_a_write_that_breaks_partway_leaves_no_temp_file(box):
    r = box("A=1\n", FAKE_SSH_RUNS_THEN_FAILS="cat >")
    assert r.returncode != 0 and "could not write" in r.stderr
    assert box.dest.read_text() == "OLD=1\n"
    assert box.leftovers() == []


def test_a_failed_move_leaves_the_old_file_and_no_temp_file(box):
    r = box("A=1\n", FAKE_SSH_FAILS_ON="mv -f")
    assert r.returncode != 0 and "could not move" in r.stderr
    assert box.dest.read_text() == "OLD=1\n"
    assert box.leftovers() == []


@pytest.mark.parametrize("dest", ["relative/app.env", "~/app.env"])
def test_a_relative_remote_path_is_refused(box, dest):
    r = box("A=1\n", str(box.src), "host", dest)
    assert r.returncode != 0 and "absolute" in r.stderr


def test_a_folder_path_is_refused(box):
    r = box("A=1\n", str(box.src), "host", str(box.dest.parent) + "/")
    assert r.returncode != 0 and "is a folder path" in r.stderr
    assert box.dest.read_text() == "OLD=1\n"


@pytest.mark.parametrize("line", [
    "MQTT_DEMO_ENV_RESOLVER={r} # the resolver",
    "MQTT_DEMO_ENV_RESOLVER={r}\t# the resolver",
    "MQTT_DEMO_ENV_RESOLVER={r}\r",
    "MQTT_DEMO_ENV_RESOLVER=  {r}  ",
    'MQTT_DEMO_ENV_RESOLVER="{r}" # the resolver',
    "MQTT_DEMO_ENV_RESOLVER='{r}'\r",
    "MQTT_DEMO_ENV_RESOLVER=false\nMQTT_DEMO_ENV_RESOLVER={r}",
], ids=["comment", "tab_comment", "crlf", "spaces", "quoted_comment", "quoted_crlf", "last_wins"])
def test_the_resolver_value_allows_comments_quotes_and_crlf(box, tmp_path, line):
    resolver = tmp_path / "resolver.sh"
    resolver.write_text(f"#!/usr/bin/env bash\nsed 's/REF:token/{VALUE}/'\n")
    resolver.chmod(0o755)
    r = box(line.format(r=resolver) + "\nTOKEN=REF:token\n")
    assert r.returncode == 0, r.stderr
    assert f"TOKEN={VALUE}" in box.dest.read_text()


@pytest.mark.parametrize("value", ['""', "''", "   ", " # nothing set"], ids=["dq", "sq", "spaces", "comment_only"])
def test_an_empty_resolver_value_copies_the_file(box, value):
    text = f"MQTT_DEMO_ENV_RESOLVER={value}\nTOKEN=REF:token\n"
    r = box(text)
    assert r.returncode == 0, r.stderr
    assert box.dest.read_text() == text


DEPLOY = SCRIPT.with_name("deploy.sh")


@pytest.mark.parametrize("remote_dir", ["relative/app", "~/app"])
def test_deploy_refuses_a_relative_remote_dir_before_contacting_the_server(tmp_path, remote_dir):
    repo = tmp_path / "repo"
    (repo / "mqtt_demo").mkdir(parents=True)
    script = repo / "mqtt_demo" / "deploy.sh"
    script.write_text(DEPLOY.read_text())
    (repo / "mqtt_demo" / ".env").write_text(
        f"SSH_HOST=host\nREMOTE_DIR={remote_dir}\nSMARTTHINGS_LOCAL_APPDATA_DIR=/srv/appdata\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "ssh-calls"
    for name in ("ssh", "scp"):
        (bin_dir / name).write_text(f'#!/usr/bin/env bash\necho "{name} $*" >> "{calls}"\nexit 1\n')
        (bin_dir / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    r = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "REMOTE_DIR must be an absolute path" in r.stderr
    assert not calls.exists()
