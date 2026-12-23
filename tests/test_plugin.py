"""Devices, the Desktop backend routes and the agent tool, wired to the fake ssh."""
import importlib.util
import json
from pathlib import Path

import pytest

from test_core import PASSWORD, core, make_bins

ROOT = Path(__file__).resolve().parent.parent
BASE = "/api/plugins/hermes-ssh-gate"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def reg(tmp_path, monkeypatch):
    """A registry with two trusted devices, proxmox and nas, both answered by the fake ssh."""
    monkeypatch.setenv("FAKE_SSH_PASSWORD", PASSWORD)
    r = core.Registry(tmp_path / "data", binaries=make_bins(tmp_path))
    for name in ("proxmox", "nas"):
        r.add(name, "fakehost", 22, "root")
        s = r.session(name)
        s.scan_host_key()
        s.trust_host_key()
    yield r
    for name in r.ids():
        r.session(name).close()


# ── registry ─────────────────────────────────────────────────────────────────────────────────────────

def test_add_validates_and_rejects_duplicates(tmp_path):
    r = core.Registry(tmp_path / "d")
    for bad in ("", "Proxmox!", "1abc", "-x", "a" * 25):
        with pytest.raises(core.SessionError):
            r.add(bad, "10.0.0.2")
    with pytest.raises(core.SessionError):
        r.add("ok", "-oProxyCommand=x")
    r.add("ok", "10.0.0.2", 2222, "admin")
    with pytest.raises(core.SessionError, match="already exists"):
        r.add("OK", "10.0.0.3")
    (entry,) = r.list()
    assert (entry["id"], entry["host"], entry["port"], entry["user"], entry["open"]) == ("ok", "10.0.0.2", 2222, "admin", False)


def test_unknown_device_names_the_known_ones(reg):
    with pytest.raises(core.SessionError, match="Devices: proxmox, nas"):
        reg.session("zimaos")


def test_devices_have_separate_sessions(reg):
    reg.session("proxmox").open(PASSWORD, 5)
    states = {d["id"]: d["open"] for d in reg.list()}
    assert states == {"proxmox": True, "nas": False}
    with pytest.raises(core.SessionError, match="closed"):
        reg.session("nas").run("echo hi")
    assert reg.session("proxmox").run("echo hi")["stdout"] == "hi\n"


def test_open_device_cannot_be_removed(reg):
    reg.session("nas").open(PASSWORD, 5)
    with pytest.raises(core.SessionError, match="Close"):
        reg.remove("nas")
    reg.session("nas").close()
    data = reg.session("nas").data_dir
    reg.remove("nas")
    assert reg.ids() == ["proxmox"] and not data.exists()


# ── backend routes ───────────────────────────────────────────────────────────────────────────────────

@pytest.fixture()
def client(reg, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    api = load("hermes_ssh_gate_api_test", ROOT / "dashboard" / "plugin_api.py")
    monkeypatch.setattr(api, "_registry", lambda: reg)
    app = FastAPI()
    app.include_router(api.router, prefix=BASE)
    return TestClient(app)


def test_api_devices_and_session_flow(client):
    assert [d["id"] for d in client.get(f"{BASE}/devices").json()["devices"]] == ["proxmox", "nas"]
    r = client.post(f"{BASE}/devices", json={"id": "zimaos", "host": "fakehost"}).json()
    assert r["id"] == "zimaos" and r["trusted"] is False

    dev = f"{BASE}/devices/proxmox"
    assert "not accepted" in client.post(f"{dev}/open", json={"password": "nope", "minutes": 5}).json()["error"]
    assert client.post(f"{dev}/open", json={"password": PASSWORD, "minutes": 10}).json()["open"] is True
    assert 290 <= client.post(f"{dev}/shorten", json={"minutes": 5}).json()["remaining_seconds"] <= 300
    assert "password" in client.post(f"{dev}/extend", json={"password": "", "minutes": 5}).json()["error"].lower()
    assert "Close" in client.post(f"{dev}/remove").json()["error"]
    assert client.post(f"{dev}/close").json()["open"] is False
    assert client.post(f"{BASE}/devices/zimaos/remove").json() == {"removed": "zimaos"}


def test_api_errors_do_not_crash(client):
    assert "minutes" in client.post(f"{BASE}/devices/proxmox/open", json={"password": PASSWORD, "minutes": "soon"}).json()["error"]
    assert "no device" in client.get(f"{BASE}/devices/ghost/status").json()["error"]


# ── agent tool ───────────────────────────────────────────────────────────────────────────────────────

class FakeCtx:
    def __init__(self):
        self.tools = {}

    def register_tool(self, name, toolset, schema, handler, **_):
        self.tools[name] = handler


def test_tool_lists_runs_and_refuses(reg, monkeypatch):
    plugin = load("hermes_ssh_gate_plugin_test", ROOT / "__init__.py")
    monkeypatch.setattr(plugin, "registry", lambda: reg)
    ctx = FakeCtx()
    plugin.register(ctx)
    tool = ctx.tools["ssh_gate"]

    listed = json.loads(tool({"device": "list"}))["devices"]
    assert [(d["device"], d["open"]) for d in listed] == [("proxmox", False), ("nas", False)]

    out = json.loads(tool({"device": "proxmox", "command": "echo hi"}))
    assert "closed" in out["error"] and "cannot be opened from here" in out["error"]
    assert "no device" in json.loads(tool({"device": "ghost", "command": "echo hi"}))["error"]

    reg.session("proxmox").open(PASSWORD, 5)
    out = json.loads(tool({"device": "proxmox", "command": "echo hi"}))
    assert out["stdout"] == "hi\n" and out["exit_code"] == 0 and out["device"] == "proxmox"
    assert out["session_minutes_left"] in (4, 5)
    assert "closed" in json.loads(tool({"device": "nas", "command": "echo hi"}))["error"]
