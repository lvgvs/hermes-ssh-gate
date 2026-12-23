import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import core  # noqa: E402

# The plugin loads core.py under this name; share one module so exception classes match.
sys.modules.setdefault("hermes_ssh_gate_core", core)

PASSWORD = "correct horse"


def make_bins(tmp_path):
    """Stand-ins for ssh and ssh-keyscan. The keyscan prints an ecdsa key first: the plugin must still
    pick ed25519 and keep only that one."""
    fake = tmp_path / "bin" / "ssh"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(f"#!/bin/sh\nexec {sys.executable} {ROOT / 'tests' / 'fake_ssh.py'} \"$@\"\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    pubs = {}
    for kind in ("ecdsa", "ed25519"):
        key = tmp_path / f"hostkey_{kind}"
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", str(key)], check=True)
        pubs[kind] = key.with_suffix(".pub").read_text().split()
    keyscan = tmp_path / "bin" / "ssh-keyscan"
    keyscan.write_text("#!/bin/sh\n" + "".join(f"echo 'fakehost {p[0]} {p[1]}'\n" for p in pubs.values()))
    keyscan.chmod(keyscan.stat().st_mode | stat.S_IEXEC)
    return {"ssh": str(fake), "keyscan": str(keyscan)}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """A Session wired to the fake ssh, with a trusted host key already in place."""
    monkeypatch.setenv("FAKE_SSH_PASSWORD", PASSWORD)
    bins = make_bins(tmp_path)

    watched = tmp_path / "authorized_keys"
    watched.write_text("ssh-ed25519 AAAA original\n")

    settings = core.Settings(host="fakehost", user="root", watch_files=(str(watched),), **bins)
    data = tmp_path / "data"
    session = core.Session(settings, data)
    session.scan_host_key()
    session.trust_host_key()
    yield session, watched
    session.close()


def wait_for(pred, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


def test_host_key_must_be_trusted_first(tmp_path):
    s = core.Session(core.Settings(host="fakehost"), tmp_path / "d")
    with pytest.raises(core.SessionError, match="host key"):
        s.open(PASSWORD, 5)


def test_scan_keeps_only_the_preferred_key_and_pins_its_type(env):
    session, _ = env
    key = session.scan_host_key()
    assert key["type"] == "ssh-ed25519" and key["fingerprint"].startswith("SHA256:")
    assert key["verify_command"] == "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    session.trust_host_key()
    lines = [ln for ln in session.known_hosts.read_text().splitlines() if ln]
    assert len(lines) == 1 and " ssh-ed25519 " in lines[0]
    assert "HostKeyAlgorithms=ssh-ed25519" in session._base_opts()
    assert session.trusted()


def test_wrong_password_is_rejected_and_leaves_nothing_open(env):
    session, _ = env
    with pytest.raises(core.SessionError, match="not accepted"):
        session.open("wrong", 5)
    assert not session.status()["open"]
    with pytest.raises(core.SessionError, match="closed"):
        session.run("echo hi")


def test_open_run_close(env):
    session, _ = env
    st = session.open(PASSWORD, 5)
    assert st["open"] and 290 <= st["remaining_seconds"] <= 300
    res = session.run("echo hello; echo oops >&2; exit 3")
    assert res == {"exit_code": 3, "stdout": "hello\n", "stderr": "oops\n"}
    st = session.close()
    assert not st["open"]
    with pytest.raises(core.SessionError, match="closed"):
        session.run("echo hi")


def test_password_is_not_stored(env):
    session, _ = env
    session.open(PASSWORD, 5)
    for path in session.data_dir.rglob("*"):
        if path.is_file():
            assert PASSWORD.encode() not in path.read_bytes(), path


def test_second_open_is_refused(env):
    session, _ = env
    session.open(PASSWORD, 5)
    with pytest.raises(core.SessionError, match="already open"):
        session.open(PASSWORD, 5)


def test_extend_needs_the_password(env):
    session, _ = env
    session.open(PASSWORD, 5)
    before = session.status()["expires_at"]
    with pytest.raises(core.SessionError, match="not accepted"):
        session.extend("wrong", 10)
    st = session.status()
    assert st["open"] and st["expires_at"] == before
    assert session.run("echo still")["stdout"] == "still\n"


def test_extend_replaces_the_master(env):
    session, _ = env
    session.open(PASSWORD, 5)
    old_ctl = session._read_state()["ctl"]
    st = session.extend(PASSWORD, 10)
    assert 890 <= st["remaining_seconds"] <= 900
    assert session._read_state()["ctl"] != old_ctl
    assert not os.path.exists(old_ctl)
    assert session.run("echo ok")["stdout"] == "ok\n"


def test_shorten_without_password(env):
    session, _ = env
    session.open(PASSWORD, 10)
    st = session.shorten(4)
    assert 350 <= st["remaining_seconds"] <= 360


def test_shorten_past_now_closes(env):
    session, _ = env
    session.open(PASSWORD, 3)
    assert not session.shorten(5)["open"]


def test_scheduled_close_fires(env):
    session, _ = env
    session.open(PASSWORD, 5)
    ctl = session._read_state()["ctl"]
    session._schedule_close(ctl, time.time() + 1)
    assert wait_for(lambda: not session.status()["open"])


def test_editing_state_cannot_postpone_a_scheduled_close(env):
    session, _ = env
    session.open(PASSWORD, 5)
    ctl = session._read_state()["ctl"]
    session._schedule_close(ctl, time.time() + 1)
    session._update_state(expires_at=time.time() + 3600)
    assert wait_for(lambda: not session.status()["open"])


def test_os_limit_ends_the_master_without_this_code(env, monkeypatch):
    session, _ = env
    monkeypatch.setattr(core, "HARD_LIMIT_GRACE", 0)
    ctl = session._start_master(PASSWORD, 2)
    master = session._local_masters()[ctl]
    assert session._master_alive(ctl)
    assert master.exited.wait(15)
    assert not session._master_alive(ctl)


def test_master_ends_when_the_owner_drops_the_terminal(env):
    session, _ = env
    session.open(PASSWORD, 5)
    master = session._local_masters()[session._read_state()["ctl"]]
    master.close_fd()  # what happens to the terminal when the gateway process exits
    assert master.exited.wait(15)
    assert not session.status()["open"]


def test_authorized_keys_change_during_session_is_reported(env):
    session, watched = env
    session.open(PASSWORD, 5)
    watched.write_text("ssh-ed25519 AAAA original\nssh-ed25519 BBBB planted\n")
    session.close()
    alert = session.status()["keys_alert"]
    assert alert and "during this session" in alert["message"]
    assert session.acknowledge_alert()["keys_alert"] is None


def test_authorized_keys_change_between_sessions_is_reported(env):
    session, watched = env
    session.open(PASSWORD, 5)
    session.close()
    watched.write_text("changed while closed\n")
    session.open(PASSWORD, 5)
    alert = session.status()["keys_alert"]
    assert alert and "since the last session" in alert["message"]


def test_unchanged_keys_raise_no_alert(env):
    session, _ = env
    session.open(PASSWORD, 5)
    session.close()
    session.open(PASSWORD, 5)
    session.close()
    assert session.status()["keys_alert"] is None


def test_duration_limits(env):
    session, _ = env
    for bad in (0, -1, core.MAX_MINUTES + 1, "x", None):
        with pytest.raises(core.SessionError):
            session.open(PASSWORD, bad)


def test_settings_validation():
    with pytest.raises(core.SessionError, match="No host"):
        core.Settings().check()
    for host, user in (("evil;rm -rf /", "root"), ("-oProxyCommand=x", "root"), ("h", "-Jx"), ("h", "a b")):
        with pytest.raises(core.SessionError):
            core.Settings(host=host, user=user).check()
    s = core.Settings.from_mapping({"host": "10.0.0.2", "port": "2222", "watch_files": "a, b"})
    assert (s.host, s.port, s.user, s.watch_files) == ("10.0.0.2", 2222, "root", ("a", "b"))
