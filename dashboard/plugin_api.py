"""Backend for the Desktop page: /api/plugins/hermes-ssh-gate/...

The gateway imports this file on its own, outside the plugin loader, so it loads core.py the same way
__init__.py does (one shared module per process). Routes are plain ``def`` so FastAPI runs them in a worker
thread: opening a session waits for the SSH login.

Every route answers 200 with a result or ``{"error": "..."}``; the page shows the error.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi import APIRouter

_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("hermes_ssh_gate_init", _ROOT / "__init__.py",
                                               submodule_search_locations=[])
_init = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_init)
core = _init.load_core()

router = APIRouter()


def _registry():
    return _init.registry()


def _do(action) -> dict:
    try:
        return action()
    except core.SessionError as exc:
        return {"error": str(exc)}
    except Exception as exc:  # report, don't 500: the page has to stay usable
        return {"error": f"{type(exc).__name__}: {exc}"}


def _body(body: dict | None) -> dict:
    return body if isinstance(body, dict) else {}


def _session(device: str):
    return _registry().session(device)


# ── devices ──────────────────────────────────────────────────────────────────────────────────────────

@router.get("/devices")
def list_devices() -> dict:
    return _do(lambda: {"devices": _registry().list()})


@router.post("/devices")
def add_device(body: dict | None = None) -> dict:
    b = _body(body)
    return _do(lambda: _registry().add(b.get("id"), b.get("host"), b.get("port") or 22, b.get("user") or "root"))


@router.post("/devices/{device}/remove")
def remove_device(device: str) -> dict:
    def act():
        _registry().remove(device)
        return {"removed": device}
    return _do(act)


# ── one device ───────────────────────────────────────────────────────────────────────────────────────

@router.get("/devices/{device}/status")
def status(device: str) -> dict:
    return _do(lambda: _session(device).status())


@router.post("/devices/{device}/hostkey/scan")
def scan_host_key(device: str) -> dict:
    return _do(lambda: _session(device).scan_host_key())


@router.post("/devices/{device}/hostkey/trust")
def trust_host_key(device: str) -> dict:
    def act():
        s = _session(device)
        s.trust_host_key()
        return s.status()
    return _do(act)


@router.post("/devices/{device}/hostkey/forget")
def forget_host_key(device: str) -> dict:
    def act():
        s = _session(device)
        s.forget_host_key()
        return s.status()
    return _do(act)


@router.post("/devices/{device}/open")
def open_session(device: str, body: dict | None = None) -> dict:
    b = _body(body)
    return _do(lambda: _session(device).open(str(b.get("password") or ""), b.get("minutes")))


@router.post("/devices/{device}/extend")
def extend_session(device: str, body: dict | None = None) -> dict:
    b = _body(body)
    return _do(lambda: _session(device).extend(str(b.get("password") or ""), b.get("minutes")))


@router.post("/devices/{device}/shorten")
def shorten_session(device: str, body: dict | None = None) -> dict:
    b = _body(body)
    return _do(lambda: _session(device).shorten(b.get("minutes")))


@router.post("/devices/{device}/close")
def close_session(device: str) -> dict:
    return _do(lambda: _session(device).close())


@router.post("/devices/{device}/alert/ack")
def acknowledge_alert(device: str) -> dict:
    return _do(lambda: _session(device).acknowledge_alert())
