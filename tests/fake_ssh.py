#!/usr/bin/env python3
"""A stand-in for OpenSSH used by the tests.

Master mode (``-M``) asks for a password on the terminal, compares it with $FAKE_SSH_PASSWORD and then
serves a Unix socket at the ``-S`` path. Client mode talks to that socket: ``-O check``, ``-O exit``, or
runs the command after ``--`` with /bin/sh on this machine. Without a live socket, clients fail with exit
code 255, like ssh with BatchMode=yes.
"""

import json
import os
import socket
import subprocess
import sys


def parse(argv):
    ctl = op = None
    master = False
    cmd = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if not a.startswith("-"):  # the destination; anything after it is the remote command
            cmd = " ".join(argv[i + 1:]) or None
            break
        if a in ("-o", "-F", "-p"):
            i += 2
            continue
        if a == "-S":
            ctl = argv[i + 1]
            i += 2
            continue
        if a == "-O":
            op = argv[i + 1]
            i += 2
            continue
        if a == "-M":
            master = True
        i += 1
    return master, ctl, op, cmd


def serve(ctl):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(ctl)
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        with conn:
            req = json.loads(conn.makefile().readline())
            if req["op"] == "check":
                conn.sendall(b'{"ok": true}\n')
            elif req["op"] == "exit":
                conn.sendall(b'{"ok": true}\n')
                os.unlink(ctl)
                sys.exit(0)
            else:
                res = subprocess.run(["/bin/sh", "-c", req["cmd"]], capture_output=True, text=True)
                conn.sendall((json.dumps({"rc": res.returncode, "out": res.stdout, "err": res.stderr}) + "\n").encode())


def client(ctl, req):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(ctl)
    except OSError as exc:
        sys.stderr.write(f"Control socket connect({ctl}): {exc}\n")
        sys.exit(255)
    with s:
        s.sendall((json.dumps(req) + "\n").encode())
        return json.loads(s.makefile().readline())


def main():
    master, ctl, op, cmd = parse(sys.argv[1:])
    if master:
        sys.stdout.write("root@fake's password: ")
        sys.stdout.flush()
        line = sys.stdin.readline().rstrip("\n")
        if line != os.environ.get("FAKE_SSH_PASSWORD", ""):
            sys.stdout.write("\r\nPermission denied, please try again.\r\n")
            sys.stdout.flush()
            sys.exit(255)
        sys.stdout.write("\r\n")
        sys.stdout.flush()
        serve(ctl)
        return
    if op in ("check", "exit"):
        client(ctl, {"op": op})
        sys.exit(0)
    res = client(ctl, {"op": "exec", "cmd": cmd or ""})
    sys.stdout.write(res["out"])
    sys.stderr.write(res["err"])
    sys.exit(res["rc"])


if __name__ == "__main__":
    main()
