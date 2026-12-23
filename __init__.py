"""Hermes SSH Gate: root SSH for the agent on the user's servers, only while the user has a session open.

Devices are added, and sessions opened, extended, shortened and closed, from the Desktop page
(desktop/plugin.js → dashboard/plugin_api.py). This half only gives the agent the ``ssh_gate`` tool, which
runs a command on one device through its open session and fails when that session is closed.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

_CORE_MODULE = "hermes_ssh_gate_core"


def load_core():
    """Load core.py once per process, shared with dashboard/plugin_api.py."""
    module = sys.modules.get(_CORE_MODULE)
    if module is None:
        spec = importlib.util.spec_from_file_location(_CORE_MODULE, Path(__file__).with_name("core.py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[_CORE_MODULE] = module
        spec.loader.exec_module(module)
    return module


def registry():
    from plugins.plugin_storage import plugin_data_dir
    core = load_core()
    return core.Registry(plugin_data_dir(core.PLUGIN_ID))


TOOL_SCHEMA = {
    "name": "ssh_gate",
    "description": (
        "Run a shell command over SSH on one of the user's servers (for example their Proxmox host), as the "
        "account the user set for that device, normally root. It works only while the user has opened a "
        "session for that device from the SSH Gate page in Hermes Desktop. You cannot open or extend a "
        "session yourself: ask the user. Call it with only `device` set to \"list\" to see the devices and "
        "which ones are open. Each call runs in a fresh non-interactive shell with no TTY and no state kept "
        "between calls."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "device": {
                "type": "string",
                "description": "Device name as shown on the SSH Gate page, e.g. 'proxmox'. Use 'list' to list them.",
            },
            "command": {
                "type": "string",
                "description": "Shell command to run on the device, e.g. 'pveversion' or 'qm list'.",
            },
            "timeout": {
                "type": "integer",
                "description": "Seconds to wait before giving up (default 120, max 3600).",
            },
        },
        "required": ["device"],
    },
}


def _device_summary(entry: dict) -> dict:
    return {
        "device": entry["id"],
        "target": f"{entry.get('user')}@{entry.get('host')}:{entry.get('port')}",
        "open": bool(entry.get("open")),
        "minutes_left": (entry.get("remaining_seconds") or 0) // 60,
    }


def register(ctx) -> None:
    core = load_core()

    def ssh_gate(args: dict, **_) -> str:
        try:
            reg = registry()
            device = str(args.get("device") or "").strip().lower()
            if device in ("", "list"):
                return json.dumps({"devices": [_device_summary(d) for d in reg.list()]})
            command = str(args.get("command") or "")
            if not command.strip():
                return json.dumps({"error": "command is empty"})
            session = reg.session(device)
            result = session.run(command, int(args.get("timeout") or 120))
            result["device"] = device
            result["session_minutes_left"] = session.status()["remaining_seconds"] // 60
            return json.dumps(result)
        except core.SessionError as exc:
            return json.dumps({"error": str(exc)})
        except Exception as exc:  # never let a plugin error break the agent's turn
            return json.dumps({"error": f"ssh_gate failed: {type(exc).__name__}: {exc}"})

    ctx.register_tool(name="ssh_gate", toolset="hermes-ssh-gate", schema=TOOL_SCHEMA,
                      handler=ssh_gate, emoji="🔐")
