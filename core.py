"""Password-gated SSH session for one host.

How it works:

* ``open`` starts one OpenSSH master connection (``ssh -M -N``) under a pseudo-terminal and types the
  password into it. The password is never written to disk, an environment variable or a log.
* The master runs under ``timeout``, so the operating system ends it shortly after the chosen time even if
  this code stops running. The pseudo-terminal is owned by the process that opened the session (the Hermes
  gateway); if that process exits, the terminal closes and the master ends with it.
* While the master is up, commands reuse it through a control socket. Clients cannot reach the server any
  other way: they run with ``BatchMode=yes``, every authentication method off and ``ProxyCommand=/bin/false``,
  so without a live master they fail.
* Extending re-authenticates with the password: a new master with the new deadline replaces the old one.
  Shortening and closing never need the password.
* While a session is open, a fingerprint of the remote key and sshd files is taken. If it changes between
  sessions or during one, ``status`` reports it until the user acknowledges it.

The process that owns the masters (the gateway) keeps the truth in memory: which master is current and
when it must close. ``state.json`` in the plugin's data folder only lets other processes (the agent's tool
may run elsewhere) find the control socket, so editing it cannot keep a master alive.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import secrets
import select
import shlex
import shutil
import signal
import subprocess
import tempfile
import termios
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

PLUGIN_ID = "hermes-ssh-gate"
MIN_MINUTES = 1
MAX_MINUTES = 24 * 60
LOGIN_TIMEOUT = 25.0
HARD_LIMIT_GRACE = 30  # seconds the OS-level limit trails the scheduled close, so the close can run its checks
KEYS_CHECK_EVERY = 60
DEFAULT_WATCH_FILES = (
    "~/.ssh/authorized_keys",
    "~/.ssh/authorized_keys2",
    "/etc/pve/priv/authorized_keys",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
)
OUTPUT_LIMIT = 60_000
MAX_SOCKET_PATH = 88  # sun_path is 108 bytes on Linux and ssh adds a 17-byte suffix while binding

# Host key types in order of preference, and the HostKeyAlgorithms value that pins each one.
_KEY_PREFERENCE = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
_KEY_ALGORITHMS = {"ssh-rsa": "rsa-sha2-512,rsa-sha2-256"}
_KEY_FILES = {
    "ssh-ed25519": "/etc/ssh/ssh_host_ed25519_key.pub",
    "ssh-rsa": "/etc/ssh/ssh_host_rsa_key.pub",
}

_PASSWORD_PROMPT = re.compile(rb"(?i)password[^:\n]*:\s*$|passphrase[^:\n]*:\s*$")
_DENIED = re.compile(rb"(?i)permission denied|authentication failed|too many authentication failures")
_HOSTKEY_FAIL = re.compile(rb"(?i)host key verification failed|remote host identification has changed|"
                           rb"no .* host key is known")
_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]*|\[[0-9A-Fa-f:.]+\]")
_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._\-]*")


class SessionError(Exception):
    """A user-facing error: the message is shown as-is in the Desktop page or returned by the tool."""


@dataclass
class Settings:
    host: str = ""
    port: int = 22
    user: str = "root"
    watch_files: tuple[str, ...] = DEFAULT_WATCH_FILES
    ssh: str = "ssh"
    keyscan: str = "ssh-keyscan"
    keygen: str = "ssh-keygen"
    timeout_bin: str = "timeout"
    setsid_bin: str = "setsid"

    @classmethod
    def from_mapping(cls, raw: dict | None) -> "Settings":
        raw = raw or {}
        files = raw.get("watch_files")
        if isinstance(files, str):
            files = files.split(",")
        if not isinstance(files, (list, tuple)):
            files = None
        files = [f.strip() for f in (files or ()) if isinstance(f, str) and f.strip()]
        try:
            port = int(raw.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        return cls(
            host=str(raw.get("host") or "").strip(),
            port=port,
            user=str(raw.get("user") or "root").strip() or "root",
            watch_files=tuple(files) or DEFAULT_WATCH_FILES,
        )

    @property
    def target(self) -> str:
        return f"{self.user}@{self.host}"

    def check(self) -> None:
        if not self.host:
            raise SessionError("No host is set for this device.")
        # Neither value may start with "-": ssh and ssh-keyscan would read it as an option.
        if not _HOST_RE.fullmatch(self.host):
            raise SessionError(f"The host {self.host!r} is not a valid hostname or IP address.")
        if not _USER_RE.fullmatch(self.user):
            raise SessionError(f"The user {self.user!r} is not a valid user name.")
        if not 1 <= self.port <= 65535:
            raise SessionError(f"The port {self.port} is out of range.")


@dataclass
class _Master:
    proc: subprocess.Popen
    fd: int
    ctl: str
    reader: threading.Thread | None = None
    exited: threading.Event = field(default_factory=threading.Event)
    _fd_lock: threading.Lock = field(default_factory=threading.Lock)
    _fd_closed: bool = False

    def close_fd(self) -> None:
        """Close the terminal exactly once; a second close could hit an unrelated reused descriptor."""
        with self._fd_lock:
            if not self._fd_closed:
                self._fd_closed = True
                try:
                    os.close(self.fd)
                except OSError:
                    pass


@dataclass
class _Owned:
    """What the owning process knows about the session it opened. Never read from disk."""
    ctl: str
    expires_at: float
    keys_baseline: str | None = None


def _now() -> float:
    return time.time()


def _minutes(value) -> int:
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        raise SessionError("Pick a duration in minutes.") from None
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise SessionError(f"The duration must be between {MIN_MINUTES} and {MAX_MINUTES} minutes.")
    return minutes


class Session:
    """One password-gated SSH session. Safe to construct per request."""

    # Per data dir, so tests with several folders do not collide. The pseudo-terminal fds in _masters must
    # stay referenced: closing one ends its master.
    _masters: dict[str, dict[str, _Master]] = {}
    _owned: dict[str, _Owned] = {}
    _timers: dict[str, threading.Timer] = {}
    _locks: dict[str, threading.RLock] = {}
    _locks_guard = threading.Lock()

    def __init__(self, settings: Settings, data_dir: Path | str):
        self.settings = settings
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.data_dir, 0o700)
        self.known_hosts = self.data_dir / "known_hosts"
        self.pending_hosts = self.data_dir / "pending_known_hosts"
        self.state_file = self.data_dir / "state.json"
        self._key = str(self.data_dir)
        # One lock per device: opening one (which waits for the SSH login) must not block the others.
        with self._locks_guard:
            self._lock = self._locks.setdefault(self._key, threading.RLock())

    # ── state shared with other processes ────────────────────────────────────────────────────────────

    @contextmanager
    def _state_lock(self):
        with open(self.data_dir / "state.lock", "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _read_state(self) -> dict:
        try:
            state = json.loads(self.state_file.read_text())
            return state if isinstance(state, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    def _write_state(self, state: dict) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.data_dir, prefix=".state-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(state, fh, indent=2)
            os.replace(tmp, self.state_file)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _update_state(self, **changes) -> dict:
        with self._lock, self._state_lock():
            state = self._read_state()
            for key, value in changes.items():
                if value is None:
                    state.pop(key, None)
                else:
                    state[key] = value
            self._write_state(state)
            return state

    def _local_masters(self) -> dict[str, _Master]:
        return self._masters.setdefault(self._key, {})

    def _mine(self) -> _Owned | None:
        """The session this process owns, if its master is still running here."""
        owned = self._owned.get(self._key)
        if owned and owned.ctl in self._local_masters():
            return owned
        return None

    def _current(self) -> tuple[str | None, float]:
        """(control socket, deadline) of the current session, from memory when this process owns it."""
        mine = self._mine()
        if mine:
            return mine.ctl, mine.expires_at
        state = self._read_state()
        try:
            return state.get("ctl") or None, float(state.get("expires_at") or 0)
        except (TypeError, ValueError):
            return None, 0.0

    # ── ssh command lines ────────────────────────────────────────────────────────────────────────────

    def _host_key_algorithms(self) -> str | None:
        try:
            for line in self.known_hosts.read_text().splitlines():
                parts = line.split()
                if len(parts) >= 2 and not line.startswith("#"):
                    return _KEY_ALGORITHMS.get(parts[1], parts[1])
        except OSError:
            pass
        return None

    def _base_opts(self) -> list[str]:
        # -F /dev/null: ignore ~/.ssh/config, so nothing there (a ProxyCommand, another host alias) can
        # see the password or redirect the connection.
        opts = [
            "-F", "/dev/null",
            "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "CheckHostIP=no",
            "-o", "LogLevel=ERROR",
            "-o", "PubkeyAuthentication=no",
            "-o", "IdentityAgent=none",
            "-o", "IdentityFile=none",
            "-o", "GSSAPIAuthentication=no",
            "-o", "HostbasedAuthentication=no",
            "-p", str(self.settings.port),
        ]
        algorithms = self._host_key_algorithms()
        if algorithms:
            opts += ["-o", f"HostKeyAlgorithms={algorithms}"]
        return opts

    def _master_cmd(self, ctl: str, seconds: int) -> list[str]:
        return [
            self.settings.timeout_bin, "--foreground", "-k", "5", str(seconds + HARD_LIMIT_GRACE),
            self.settings.ssh, *self._base_opts(),
            "-M", "-N", "-S", ctl,
            "-o", "ControlPersist=no",
            "-o", "PreferredAuthentications=keyboard-interactive,password",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "--", self.settings.target,
        ]

    def _client_cmd(self, ctl: str, *extra: str) -> list[str]:
        # A client must only ever talk to the master. If the socket is gone, ssh would try a direct
        # connection: ProxyCommand=/bin/false makes that fail, and no authentication method is left on.
        return [
            self.settings.ssh, *self._base_opts(),
            "-S", ctl,
            "-o", "ControlMaster=no",
            "-o", "BatchMode=yes",
            "-o", "ProxyCommand=/bin/false",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            *extra,
            "--", self.settings.target,
        ]

    def _new_ctl_path(self) -> str:
        run = self.data_dir / "run"
        run.mkdir(exist_ok=True)
        os.chmod(run, 0o700)
        path = str(run / f"c-{secrets.token_hex(4)}")
        if len(path) > MAX_SOCKET_PATH:
            path = os.path.join(tempfile.mkdtemp(prefix="sshgate-", dir="/tmp"), "c")
        if len(path) > MAX_SOCKET_PATH:
            raise SessionError("No short enough folder for the SSH control socket.")
        return path

    def _master_alive(self, ctl: str | None) -> bool:
        if not ctl or not os.path.exists(ctl):
            return False
        try:
            res = subprocess.run(self._client_cmd(ctl, "-O", "check"), capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return res.returncode == 0

    # ── host key ─────────────────────────────────────────────────────────────────────────────────────

    def trusted(self) -> bool:
        if not self.settings.host or not self.known_hosts.exists():
            return False
        res = subprocess.run([self.settings.keygen, "-F", self._known_hosts_name(), "-f", str(self.known_hosts)],
                             capture_output=True, text=True)
        return res.returncode == 0 and bool(res.stdout.strip())

    def _known_hosts_name(self) -> str:
        host = self.settings.host
        return host if self.settings.port == 22 else f"[{host}]:{self.settings.port}"

    def scan_host_key(self) -> dict:
        """Fetch the server's preferred host key and return its fingerprint for the user to compare.

        Only one key is kept and later logins are pinned to its type. Offering every type for a "one of
        them matches" check would let someone in the middle pass the real key for one type and their own
        for another."""
        self.settings.check()
        try:
            res = subprocess.run(
                [self.settings.keyscan, "-T", "8", "-p", str(self.settings.port), "--", self.settings.host],
                capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            raise SessionError(f"{self.settings.host} did not answer on port {self.settings.port}.") from None
        found = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and not line.startswith("#"):
                found.setdefault(parts[1], line)
        key_type = next((t for t in _KEY_PREFERENCE if t in found), None)
        if key_type is None:
            raise SessionError(f"Could not read a supported host key from {self.settings.host}:{self.settings.port}.")
        self.pending_hosts.write_text(found[key_type] + "\n")
        os.chmod(self.pending_hosts, 0o600)
        fp = subprocess.run([self.settings.keygen, "-lf", str(self.pending_hosts)], capture_output=True, text=True)
        parts = fp.stdout.split()
        if len(parts) < 2:
            raise SessionError("Could not compute the host key fingerprint.")
        key_file = _KEY_FILES.get(key_type, "/etc/ssh/ssh_host_ecdsa_key.pub")
        return {
            "type": key_type,
            "fingerprint": parts[1],
            "verify_command": f"ssh-keygen -lf {key_file}",
        }

    def trust_host_key(self) -> None:
        if not self.pending_hosts.exists():
            raise SessionError("Fetch the host key first.")
        os.replace(self.pending_hosts, self.known_hosts)
        os.chmod(self.known_hosts, 0o600)

    def forget_host_key(self) -> None:
        if self.is_open():
            raise SessionError("Close the session before removing the trusted host key.")
        for path in (self.known_hosts, self.pending_hosts):
            path.unlink(missing_ok=True)

    # ── session lifecycle ────────────────────────────────────────────────────────────────────────────

    def is_open(self) -> bool:
        ctl, deadline = self._current()
        if not ctl:
            return False
        if deadline <= _now() or not self._master_alive(ctl):
            self._forget_session(ctl)
            return False
        return True

    def status(self) -> dict:
        open_ = self.is_open()
        state = self._read_state()
        ctl, deadline = self._current()
        if open_ and _now() - float(state.get("keys_checked_at") or 0) > KEYS_CHECK_EVERY:
            self._check_keys(ctl=ctl)
            state = self._read_state()
        return {
            "configured": bool(self.settings.host),
            "host": self.settings.host,
            "port": self.settings.port,
            "user": self.settings.user,
            "trusted": self.trusted(),
            "open": open_,
            "opened_at": state.get("opened_at") if open_ else None,
            "expires_at": deadline if open_ else None,
            "remaining_seconds": max(0, int(deadline - _now())) if open_ else 0,
            "keys_alert": state.get("keys_alert"),
        }

    def open(self, password: str, minutes) -> dict:
        minutes = _minutes(minutes)
        self.settings.check()
        if not self.trusted():
            raise SessionError("Confirm the server's host key before opening a session.")
        with self._lock:
            if self.is_open():
                raise SessionError("A session is already open. Extend it instead.")
            self._stop_all_local()
            expires = _now() + minutes * 60
            ctl = self._start_master(password, minutes * 60)
            self._owned[self._key] = _Owned(ctl=ctl, expires_at=expires)
            self._update_state(ctl=ctl, opened_at=_now(), expires_at=expires)
            self._schedule_close(ctl, expires)
            self._check_keys(baseline=True, ctl=ctl)
        return self.status()

    def extend(self, password: str, minutes) -> dict:
        minutes = _minutes(minutes)
        with self._lock:
            if not self.is_open():
                raise SessionError("No session is open.")
            old_ctl, deadline = self._current()
            new_expires = deadline + minutes * 60
            seconds = int(new_expires - _now())
            if seconds > MAX_MINUTES * 60:
                raise SessionError(f"A session can stay open for at most {MAX_MINUTES} minutes from now.")
            ctl = self._start_master(password, seconds)
            previous = self._owned.get(self._key)
            self._owned[self._key] = _Owned(ctl=ctl, expires_at=new_expires,
                                            keys_baseline=previous.keys_baseline if previous else None)
            self._update_state(ctl=ctl, expires_at=new_expires)
            self._schedule_close(ctl, new_expires)
            self._stop_master(old_ctl)
            self._stop_all_local(keep=ctl)
        return self.status()

    def shorten(self, minutes) -> dict:
        minutes = _minutes(minutes)
        with self._lock:
            if not self.is_open():
                raise SessionError("No session is open.")
            ctl, deadline = self._current()
            new_expires = deadline - minutes * 60
            if new_expires <= _now() + 5:
                return self.close()
            mine = self._mine()
            if mine:
                mine.expires_at = new_expires
            self._update_state(expires_at=new_expires)
            self._schedule_close(ctl, new_expires)
        return self.status()

    def close(self, ctl: str | None = None) -> dict:
        """End the session. In the owning process this stops every master it started, whatever the
        state file says."""
        with self._lock:
            current, _ = self._current()
            target = ctl or current
            if target and self._master_alive(target):
                self._check_keys(ctl=target)
            self._cancel_timer()
            self._owned.pop(self._key, None)
            self._stop_master(target)
            self._stop_all_local()
            self._forget_session(None)
        return self.status()

    def acknowledge_alert(self) -> dict:
        self._update_state(keys_alert=None)
        return self.status()

    # ── running commands (the agent's tool) ──────────────────────────────────────────────────────────

    def run(self, command: str, timeout: int = 120, ctl: str | None = None) -> dict:
        command = (command or "").strip()
        if not command:
            raise SessionError("command is empty")
        if ctl is None:
            self.settings.check()
            if not self.is_open():
                raise SessionError(
                    "The SSH session for this device is closed. Ask the user to open it from the SSH Gate page "
                    "in Hermes Desktop; it cannot be opened from here.")
            ctl, _ = self._current()
        timeout = max(1, min(int(timeout or 120), 3600))
        try:
            res = subprocess.run([*self._client_cmd(ctl), command],
                                 capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"exit_code": None, "error": f"timed out after {timeout}s"}
        out = res.stdout.decode("utf-8", "replace")
        err = res.stderr.decode("utf-8", "replace")
        result = {"exit_code": res.returncode, "stdout": out[-OUTPUT_LIMIT:], "stderr": err[-OUTPUT_LIMIT:]}
        if len(out) > OUTPUT_LIMIT or len(err) > OUTPUT_LIMIT:
            result["truncated"] = True
        return result

    # ── internals ────────────────────────────────────────────────────────────────────────────────────

    def _start_master(self, password: str, seconds: int) -> str:
        if not password:
            raise SessionError("Enter the password.")
        for binary in (self.settings.ssh, self.settings.timeout_bin, self.settings.setsid_bin):
            if not shutil.which(binary):
                raise SessionError(f"{binary} was not found on the Hermes machine.")
        ctl = self._new_ctl_path()
        # setsid --ctty makes the pseudo-terminal the controlling terminal, which is where ssh reads the
        # password from. subprocess is used instead of pty.fork(): forking a multi-threaded process (the
        # gateway) and running Python in the child can deadlock.
        cmd = [self.settings.setsid_bin, "--ctty", "--wait", *self._master_cmd(ctl, seconds)]
        fd, slave = pty.openpty()
        try:
            attrs = termios.tcgetattr(slave)
            attrs[3] &= ~termios.ECHO  # never echo the password back, whatever the child does
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
            proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        except OSError as exc:
            os.close(fd)
            raise SessionError(f"Could not start ssh: {exc}") from None
        finally:
            os.close(slave)
        master = _Master(proc=proc, fd=fd, ctl=ctl)
        try:
            self._login(master, password)
        except BaseException:
            self._kill(master)
            self._remove_ctl(ctl)
            raise
        finally:
            password = None  # noqa: F841 — drop our reference as early as possible
        master.reader = threading.Thread(target=self._drain, args=(master,), daemon=True,
                                         name=f"{PLUGIN_ID}-master")
        self._local_masters()[ctl] = master
        master.reader.start()
        return ctl

    def _login(self, master: _Master, password: str) -> None:
        buf = b""
        sent = False
        deadline = time.monotonic() + LOGIN_TIMEOUT
        while time.monotonic() < deadline:
            if sent and os.path.exists(master.ctl) and self._master_alive(master.ctl):
                return
            ready, _, _ = select.select([master.fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master.fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                buf = (buf + chunk)[-4096:]
                if _HOSTKEY_FAIL.search(buf):
                    raise SessionError("The server's host key does not match the trusted one. If the server "
                                       "was reinstalled, remove the trusted key and confirm the new one.")
                if _DENIED.search(buf):
                    raise SessionError("The password was not accepted.")
                if _PASSWORD_PROMPT.search(buf):
                    if sent:
                        raise SessionError("The password was not accepted.")
                    os.write(master.fd, password.encode() + b"\n")
                    sent = True
                    buf = b""
            if self._reap(master):
                break
        if sent:
            # Nothing read after the password goes into the message, in case it was echoed.
            raise SessionError("Could not open the session: the server closed the connection or did not "
                               "answer in time.")
        tail = buf.decode("utf-8", "replace").strip().splitlines()
        hint = f" ({tail[-1][:200]})" if tail else ""
        raise SessionError(f"The server did not ask for a password{hint}. Check that password login is "
                           f"allowed for {self.settings.user}.")

    def _drain(self, master: _Master) -> None:
        """Keep reading the terminal so the master never blocks on output; notice when it exits."""
        while True:
            try:
                ready, _, _ = select.select([master.fd], [], [], 1.0)
                if ready and not os.read(master.fd, 4096):
                    break
            except (OSError, ValueError):
                break
            if self._reap(master):
                break
        master.close_fd()
        for _ in range(50):  # the terminal is gone; give the process a moment to exit, then reap it
            if self._reap(master):
                break
            time.sleep(0.1)
        master.exited.set()
        with self._lock:
            self._local_masters().pop(master.ctl, None)
            self._remove_ctl(master.ctl)
            owned = self._owned.get(self._key)
            if owned and owned.ctl == master.ctl:
                self._owned.pop(self._key, None)
                self._cancel_timer()
            self._forget_session(master.ctl)

    @staticmethod
    def _reap(master: _Master) -> bool:
        return master.proc.poll() is not None

    def _kill(self, master: _Master) -> None:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if self._reap(master):  # already gone (and reaped): its pid may belong to someone else now
                break
            try:
                os.killpg(master.proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                try:
                    os.kill(master.proc.pid, sig)
                except ProcessLookupError:
                    pass
            for _ in range(20):
                if self._reap(master):
                    break
                time.sleep(0.05)
            else:
                continue
            break
        if master.reader is None:  # once the reader runs, it owns the terminal and closes it on exit
            master.close_fd()

    def _stop_master(self, ctl: str | None) -> None:
        if not ctl:
            return
        if os.path.exists(ctl):
            try:
                subprocess.run(self._client_cmd(ctl, "-O", "exit"), capture_output=True, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                pass
        master = self._local_masters().pop(ctl, None)
        if master is not None:
            self._kill(master)
            master.exited.wait(10)
        self._remove_ctl(ctl)

    def _stop_all_local(self, keep: str | None = None) -> None:
        for ctl in list(self._local_masters()):
            if ctl != keep:
                self._stop_master(ctl)

    @staticmethod
    def _remove_ctl(ctl: str) -> None:
        try:
            os.unlink(ctl)
        except OSError:
            pass
        parent = os.path.dirname(ctl)
        if os.path.basename(parent).startswith(("sshgate-", "pxssh-")):  # pxssh-: 0.1.0 and 0.1.1
            try:
                os.rmdir(parent)
            except OSError:
                pass

    def _forget_session(self, ctl: str | None) -> None:
        """Drop the session from the state file; with a ctl, only if that is still the recorded one."""
        with self._lock, self._state_lock():
            current = self._read_state()
            if ctl and current.get("ctl") not in (None, ctl):
                return  # a newer master replaced this one
            for key in ("ctl", "opened_at", "expires_at"):
                current.pop(key, None)
            self._write_state(current)

    def _schedule_close(self, ctl: str, expires_at: float) -> None:
        self._cancel_timer()
        timer = threading.Timer(max(0.0, expires_at - _now()), self._timer_close, args=(ctl,))
        timer.daemon = True
        self._timers[self._key] = timer
        timer.start()

    def _timer_close(self, ctl: str) -> None:
        with self._lock:
            owned = self._owned.get(self._key)
            if (owned and owned.ctl == ctl) or ctl in self._local_masters():
                self.close(ctl)

    def _cancel_timer(self) -> None:
        timer = self._timers.pop(self._key, None)
        if timer is not None and timer is not threading.current_thread():
            timer.cancel()

    def _check_keys(self, baseline: bool = False, ctl: str | None = None) -> None:
        """Fingerprint the watched remote files and compare with what was seen before.

        ``baseline`` (at open) compares with the last session's value from disk. Later checks compare with
        the value this process recorded at open, so editing the state file cannot hide a change during a
        session. A check that cannot run is reported too."""
        quoted = " ".join("~/" + shlex.quote(f[2:]) if f.startswith("~/") else shlex.quote(f)
                          for f in self.settings.watch_files)
        script = (f'rc=0; for f in {quoted}; do '
                  f'if [ -d "$f" ]; then out=$(find "$f" -type f -exec sha256sum {{}} +) || rc=1; '
                  f'printf "%s\\n" "$out" | sort; '
                  f'elif [ -e "$f" ]; then sha256sum "$f" || rc=1; else echo "missing $f"; fi; done; exit $rc')
        try:
            res = self.run(script, timeout=20, ctl=ctl)
        except SessionError:
            return
        now = _now()
        if res.get("exit_code") != 0:
            self._update_state(keys_checked_at=now, keys_alert={
                "at": now,
                "message": f"The key file check on {self.settings.host} failed "
                           f"(exit code {res.get('exit_code')}). Check the watched files by hand.",
            })
            return
        digest = res.get("stdout", "").strip()
        owned = self._owned.get(self._key)
        if baseline:
            previous = self._read_state().get("keys_digest")
            when = "since the last session"
            if owned and owned.ctl == ctl:
                owned.keys_baseline = digest
        else:
            previous = owned.keys_baseline if owned and owned.keys_baseline else self._read_state().get("keys_digest")
            when = "during this session"
        changes: dict = {"keys_digest": digest, "keys_checked_at": now}
        if previous is not None and previous != digest:
            changes["keys_alert"] = {
                "at": now,
                "message": f"SSH key or sshd files on {self.settings.host} changed {when}. "
                           f"Check them for keys or settings you did not add.",
                "before": previous,
                "after": digest,
            }
            if owned and owned.ctl == ctl:
                owned.keys_baseline = digest
        self._update_state(**changes)


# ── devices ──────────────────────────────────────────────────────────────────────────────────────────

_DEVICE_ID_RE = re.compile(r"[a-z][a-z0-9-]{0,23}")


class Registry:
    """The devices the user added from the Desktop page, each with its own Session and data folder.

    ``devices.json`` holds name, host, port and user per device; nothing secret. Each device keeps its
    trusted host key and session state in ``devices/<name>/``.
    """

    def __init__(self, root: Path | str, binaries: dict | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.file = self.root / "devices.json"
        self.binaries = binaries or {}  # tests point ssh / ssh-keyscan at stand-ins

    @contextmanager
    def _locked(self):
        with open(self.root / "devices.lock", "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.file.read_text())
        except (FileNotFoundError, ValueError):
            return []
        devices = data.get("devices") if isinstance(data, dict) else None
        return [d for d in devices or [] if isinstance(d, dict) and _DEVICE_ID_RE.fullmatch(str(d.get("id", "")))]

    def _save(self, devices: list[dict]) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".devices-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump({"devices": devices}, fh, indent=2)
            os.replace(tmp, self.file)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _settings(self, device: dict) -> Settings:
        settings = Settings.from_mapping(device)
        for name, value in self.binaries.items():
            setattr(settings, name, value)
        return settings

    def ids(self) -> list[str]:
        return [d["id"] for d in self._load()]

    def session(self, device_id: str) -> Session:
        device_id = str(device_id or "").strip().lower()
        for device in self._load():
            if device["id"] == device_id:
                return Session(self._settings(device), self.root / "devices" / device_id)
        known = ", ".join(self.ids()) or "none yet"
        raise SessionError(f"There is no device named {device_id!r}. Devices: {known}.")

    def list(self) -> list[dict]:
        out = []
        for device in self._load():
            try:
                status = Session(self._settings(device), self.root / "devices" / device["id"]).status()
            except Exception as exc:  # one broken device must not hide the others
                status = {"open": False, "error": f"{type(exc).__name__}: {exc}"}
            out.append({"id": device["id"], **status})
        return out

    def add(self, device_id: str, host: str, port=22, user: str = "root") -> dict:
        device_id = str(device_id or "").strip().lower()
        if not _DEVICE_ID_RE.fullmatch(device_id):
            raise SessionError("A device name starts with a letter and uses up to 24 lowercase letters, digits "
                               "or dashes, e.g. proxmox or nas-1.")
        try:
            port = int(port or 22)
        except (TypeError, ValueError):
            raise SessionError("The port must be a number.") from None
        settings = Settings(host=str(host or "").strip(), port=port, user=str(user or "root").strip() or "root")
        settings.check()
        with self._locked():
            devices = self._load()
            if any(d["id"] == device_id for d in devices):
                raise SessionError(f"A device named {device_id!r} already exists.")
            devices.append({"id": device_id, "host": settings.host, "port": settings.port, "user": settings.user})
            self._save(devices)
        return self.session(device_id).status() | {"id": device_id}

    def remove(self, device_id: str) -> None:
        session = self.session(device_id)
        if session.is_open():
            raise SessionError("Close this device's session before removing it.")
        with self._locked():
            self._save([d for d in self._load() if d["id"] != session.data_dir.name])
        shutil.rmtree(session.data_dir, ignore_errors=True)
