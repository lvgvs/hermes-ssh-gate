"""Regression tests for the issues found in the independent review."""
import time

import pytest

from test_core import PASSWORD, core, env  # noqa: F401 — pytest fixture


def test_clients_cannot_reach_the_server_without_the_master(env):  # noqa: F811
    session, _ = env
    cmd = session._client_cmd("/nonexistent/socket")
    for opt in ("ProxyCommand=/bin/false", "BatchMode=yes", "PasswordAuthentication=no",
                "KbdInteractiveAuthentication=no", "PubkeyAuthentication=no", "IdentityAgent=none",
                "IdentityFile=none", "GSSAPIAuthentication=no", "HostbasedAuthentication=no"):
        assert opt in cmd, opt
    assert cmd[-2:] == ["--", "root@fakehost"]


def test_editing_state_cannot_keep_the_master_alive_after_close(env):  # noqa: F811
    session, _ = env
    session.open(PASSWORD, 5)
    real = session._read_state()["ctl"]
    session._update_state(ctl="/tmp/not-the-real-socket")  # what an agent could do to the file
    assert not session.close()["open"]
    assert not session._master_alive(real)


def test_shorten_uses_the_owned_deadline_and_master(env):  # noqa: F811
    session, _ = env
    session.open(PASSWORD, 10)
    real = session._read_state()["ctl"]
    session._update_state(ctl="/tmp/fake", expires_at=time.time() + 86400)
    st = session.shorten(4)
    assert 350 <= st["remaining_seconds"] <= 360
    assert session._current()[0] == real


def test_failed_key_check_is_reported(env):  # noqa: F811
    session, watched = env
    other = watched.with_name("other_keys")
    other.write_text("x\n")
    session.settings.watch_files = (str(watched), str(other))  # the unreadable file is not the last one
    session.open(PASSWORD, 5)
    watched.chmod(0)  # sha256sum cannot read it
    try:
        session._check_keys(ctl=session._current()[0])
    finally:
        watched.chmod(0o600)
    alert = session.status()["keys_alert"]
    assert alert and "failed" in alert["message"]


def test_watched_directory_is_fingerprinted(env, tmp_path):  # noqa: F811
    session, _ = env
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (d / "a.conf").write_text("PermitRootLogin yes\n")
    session.settings.watch_files = (str(d),)
    session.open(PASSWORD, 5)
    (d / "b.conf").write_text("AuthorizedKeysFile /tmp/keys\n")
    session.close()
    assert "during this session" in session.status()["keys_alert"]["message"]


def test_in_session_change_is_caught_even_if_the_state_file_is_edited(env):  # noqa: F811
    session, watched = env
    session.open(PASSWORD, 5)
    watched.write_text("planted\n")
    session._update_state(keys_digest="whatever the agent wrote")
    session.close()
    assert "during this session" in session.status()["keys_alert"]["message"]


def test_settings_ignore_bad_watch_file_entries():
    s = core.Settings.from_mapping({"host": "h", "watch_files": ["a", 3, None, " "]})
    assert s.watch_files == ("a",)
    assert core.Settings.from_mapping({"host": "h", "watch_files": 5}).watch_files == core.DEFAULT_WATCH_FILES


def test_no_password_text_in_errors_after_sending(env, monkeypatch):  # noqa: F811
    session, _ = env
    monkeypatch.setattr(core, "LOGIN_TIMEOUT", 2.0)
    # A server that never finishes the login after the password: the error must not quote terminal output.
    monkeypatch.setattr(session, "_master_alive", lambda ctl: False)
    with pytest.raises(core.SessionError) as exc:
        session._start_master(PASSWORD, 60)
    assert PASSWORD not in str(exc.value)
