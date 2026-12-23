# Hermes SSH Gate

A Hermes plugin that lets your agent run commands over SSH on your machines, only while you allow it. You add each machine on a page in Hermes Desktop, open a session with that machine's password and pick how long it stays open. When the time runs out or you press **Close now**, the agent's commands to that machine stop working. No password or key is stored on the Hermes machine.

> [!WARNING]
> **This plugin does not stop an agent that sets out to get your password.** It keeps an agent that makes a mistake, or one that follows instructions planted in a web page or a file, from running commands while a session is closed. An agent that deliberately goes after the password can capture it the next time you open a session, because the agent and the Hermes gateway run as the same operating-system user. If the same password also opens something else, such as the Proxmox web UI, the agent gets that too. Only use this with a model you would trust with the accounts you add. Details are under [Security notes](#security-notes).

> [!NOTE]
> This plugin was written with an AI coding agent and reviewed by a human.

## What you get

- An **SSH Gate** page in the Desktop sidebar. It lists your devices with their state and time left. Add a device with a name, host, port and user, confirm its host key once, and open sessions from there.
- Each device has its own session and deadline. Several can be open at the same time.
- **Open** asks for the password and a duration between 1 minute and 24 hours.
- **Extend** adds time and asks for the password again.
- **Shorten** takes time off. **Close now** ends the session. Neither needs the password.
- An `ssh_gate` tool for the agent. It takes a device name and runs one command per call while that device's session is open. When the session is closed, it returns an error that tells the agent to ask you. With the device set to `list`, it shows the devices and which ones are open.
- A warning on the page when a machine's SSH key files or sshd settings change during a session or between sessions.

## What it works with

The plugin was first written for a Proxmox VE host. Nothing in it depends on Proxmox, so any machine that fits the list below works the same way: a NAS, a VM, a container with its own sshd, a Raspberry Pi.

**Supported:**

- Linux and other Unix-like machines running an OpenSSH-compatible server.
- Password login for the account you add. The SSH server has to ask for the password once, at a `password` or `keyboard-interactive` prompt whose text contains "password".
- Any account. `root` is the default because that is the usual reason to want a gate, but a normal user works too.
- Any SSH port, reachable directly from the Hermes machine.
- Commands that run without a terminal and without input, and finish within an hour. Each call starts a fresh shell, and the agent gets the last 60,000 characters of output.

**Not supported:**

- **Key-only machines.** The session opens with a password. A machine that refuses password login can't be added.
- **Two-factor login.** A second prompt after the password, such as a one-time code, makes the login fail.
- **Jump hosts and SSH config.** The plugin ignores `~/.ssh/config` and turns off `ProxyCommand`, so a machine behind a bastion host can't be reached.
- **Interactive programs and file transfer.** There is no terminal and no stdin, so `top`, editors, `sudo` with a password prompt, `scp` and `sftp` don't work. The agent can still write files with shell commands such as `cat > file <<'EOF'`.
- **Machines without `sh` and `sha256sum`.** Windows OpenSSH and network gear with their own CLI may accept commands, but the file-change check can't run there and the page shows a warning on every check.
- **Hermes on Windows or macOS.** The gateway has to run on Linux. Desktop itself can run anywhere.

## How it works

Opening a session starts one OpenSSH master connection (`ssh -M`) on the Hermes machine. The plugin types your password into it through a pseudo-terminal and keeps no copy. The password never goes into a file, an environment variable or a log.

The agent's commands go through that master's control socket. They run with every login method turned off and with `ProxyCommand=/bin/false`, so when the master is gone they cannot open a connection of their own.

Three things end the master:

1. **The deadline.** The Hermes gateway closes the session at the time shown on the page. The master also runs under `timeout`, so the operating system kills it 30 seconds after the deadline you set when opening or extending, even if Hermes hangs.
2. **You.** Shorten or close it from the page.
3. **The gateway stopping.** The gateway owns the pseudo-terminal. If it exits or restarts, the terminal closes and the master ends with it.

Extending logs in again with the password and replaces the master with a new one that has the later deadline.

Before the first login to a device you confirm one host key on the page. From then on SSH only accepts that key for it.

## Requirements

- Hermes Agent with the gateway running on Linux, and Hermes Desktop. Developed on Hermes Agent 1.0.8.
- On the Hermes machine: the OpenSSH client (`ssh`, `ssh-keyscan`, `ssh-keygen`), `timeout` from coreutils and `setsid` from util-linux. Debian and Ubuntu ship all of them.
- On each machine: what [What it works with](#what-it-works-with) lists.

## Install

**From Hermes Desktop.** On the plugins page (**Hermes Market → Plugins**, or **Capabilities → Plugins** in the classic layout), choose **Install from Git**, paste `https://github.com/lvgvs/hermes-ssh-gate` and keep both the agent and Desktop parts selected. If Desktop is connected to a remote gateway, the agent part is installed on the gateway and the page on your computer.

**From a terminal on the gateway machine:**

```sh
hermes plugins install lvgvs/hermes-ssh-gate --enable --force
```

The terminal installs only the agent part. Install the page from Desktop as above.

Hermes scans community plugins before installing them. This one gets a caution verdict, because it calls `ssh` and reads `authorized_keys` files, which is what it is for. To install it anyway, turn on **Force reinstall** in Desktop, or pass `--force` in the terminal. Read the findings first.

The installer loads the plugin into the running gateway. If it reports that a restart is needed, run:

```sh
hermes gateway restart
```

Adding or removing devices later needs no restart. The agent sees the change on its next call.

## Update

On Hermes Agent 1.0.8, updating the plugin from the plugins page refreshes only the agent part on the gateway. The SSH Gate page on your computer stays on the version you first installed. To update the page as well, run **Install from Git** again with the same URL and **Force reinstall** turned on, then reload the page.

## Set up a device

1. Open **SSH Gate** in the Desktop sidebar and fill in **Add a device**: a name, the host, the SSH port and the user. The name is how you and the agent refer to the device, for example `proxmox` or `nas`. It uses lowercase letters, digits and dashes.
2. Press **Fetch host key**. The page shows one fingerprint, ed25519 if the machine has one, and the command that prints it on the machine.
3. Run that command on the machine through a path you already trust: its physical console, a hypervisor console, or a web shell such as Proxmox's **Shell** under your node. For an ed25519 key:

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   If both fingerprints are identical, press **It matches, trust it**. If they differ, a different machine is answering in place of yours, so stop there.
4. Enter the password, pick a duration and press **Open**.

The agent can now use the `ssh_gate` tool on that device. Ask it for the disk usage on `nas` and it will run `df -h` there.

To remove a device, close its session first, then use **Remove this device** under it. Its trusted host key is deleted with it.

## Watched files

On every device the plugin fingerprints these files and folders and compares them across sessions. `~` is the home folder of the account you added.

- `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2`
- `/etc/ssh/sshd_config` and everything in `/etc/ssh/sshd_config.d`
- `/etc/pve/priv/authorized_keys`, the cluster-wide key file on Proxmox VE

A file that does not exist is fine. If the account can't read one, or the check can't run at all, the page shows that as a warning. With a normal user the sshd files are usually readable, and on Proxmox the cluster key file shows as missing because only root can see it.

## Security notes

- **While a session is open, the agent has that account on that machine.** With `root` that means the whole machine, and on a hypervisor every guest on it: Proxmox reaches into containers with `pct exec` and into VMs with `qm guest exec`. Nobody approves the agent's commands one by one. Keep sessions as short as the work allows, and add a normal user where root isn't needed.
- **The agent can keep its access after the session ends.** During a session it could add its own SSH key or change the sshd settings, then log in later without this plugin. No plugin can prevent that. The page warns you when the watched files change, so check them when it does. The check runs when a session opens and closes, and about once a minute while the page is open or the agent is using the tool. Root can also fool the check, so a quiet page proves nothing.
- **A determined agent can get the password.** The agent and the gateway run as the same operating-system user, and the password passes through the gateway when you open or extend a session. An agent that sets out to capture it can do so: by restarting the gateway under a debugger, editing the plugin's files, or changing a device's host to a machine it controls. Switching to SSH keys would not change this, because Hermes would have to hold the key or its passphrase, and the agent can read anything Hermes holds. While a session is closed, the plugin does stop an agent that makes a mistake or follows instructions planted in a web page or a file.
- **The password travels from Desktop to the gateway.** If Desktop connects over plain `http://`, anyone on that network can read it. Connect over HTTPS if you don't trust the network.
- **The machines' own SSH settings stay as they are.** Password login for that account remains open to anyone who can reach the machine.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install pytest fastapi httpx
.venv/bin/python -m pytest tests
```

The tests swap `ssh` for `tests/fake_ssh.py`, a stand-in that asks for a password on a terminal and serves a control socket. They cover wrong passwords, extending and shortening, the operating-system time limit, the gateway dropping the terminal, edits to `state.json`, host key pinning, the file-change warning, and several devices with separate sessions.

## License

MIT
