# Server agent

For Linux servers with systemd, on x86-64 or ARM64. It gives you terminals, files, commands and health figures in
WarnHack Terminal.

**It runs as root, and so do the terminals it opens, unless you [limit it](permissions.md#limit-the-server-agent).**

## Install

In the web app, open **Settings, Install Agents, Server Agent** and copy the command. It looks like this:

```bash
curl -fsSL "https://terminalapi.warnhack.com/install/server-agent?token=YOUR_TOKEN" | sudo bash
```

The token is good for one hour and for one server. The script:

1. Downloads the program and checks its checksum, and the signature if `minisign` or OpenSSL 3 is there. If something is
   wrong, it stops and installs nothing. If it cannot check the signature, it says so and goes on. The program becomes
   `/usr/local/bin/warnhack-server-agent`. The script comes from the same server as the program; to be independent of it,
   [check by hand](verify-and-build.md#check-a-download).
2. Creates the folders `/etc/warnhack/server-agent` and `/var/log/warnhack/server-agent`.
3. Creates and enables the service `/etc/systemd/system/warnhack-server-agent.service`, which runs as root.
4. Registers the server with WarnHack and starts the service.

It needs `curl`, `systemd`, `su` and `bash`. Without a token the script does steps 1 to 3 and tells you how to register.

**Installing over a running agent** works. The old one keeps working until the script restarts the service at the end,
which closes open terminals.

## Look after it

```bash
sudo systemctl status warnhack-server-agent
sudo tail -f /var/log/warnhack/server-agent/server-agent.log
sudo systemctl restart warnhack-server-agent      # closes open terminals
warnhack-server-agent --version
sudo warnhack-server-agent --update               # newer version now, closes open terminals
```

It updates itself, unless you [turn that off](configuration.md#turn-automatic-updates-off).

The log goes to that file. `journalctl` shows only when the service was started and stopped.

Files on the server:

| Path | Content |
|---|---|
| `/usr/local/bin/warnhack-server-agent` | The program. After an update also `.bak`, the version before |
| `/etc/warnhack/server-agent/agent.conf` | Settings and credentials, encrypted |
| `/etc/warnhack/config.key` | The key for it |
| `/etc/warnhack/server-agent/certs/` | Certificate and private key |
| `/var/log/warnhack/server-agent/` | Log |
| `~/.warnhack/jobs/` | Scripts and output of background jobs that an AI tool started |

## Good to know

- **`/tmp` is different.** The service has its own temporary folder. Terminals opened through WarnHack, and the file
  manager, see another `/tmp` than your SSH session. Use a folder elsewhere to exchange files.
- **The shell is always bash**, with your `.bashrc`. The prompt is red for root and green for others.
- **A restart of the agent closes its terminals** and ends what they started. For long work, use `systemd-run`, or a
  `tmux` that was started over SSH.
- **Three terminals for each person**, ten in all. Change it with [`MAX_PER_USER` and
  `MAX_CHANNELS`](configuration.md#server-agent).
- **Containers and systems without systemd** are not covered by the install script.

## Uninstall

Over SSH or at the machine:

```bash
sudo warnhack-server-agent --uninstall
```

This tells WarnHack to cancel the agent's credentials, stops and removes the service, and deletes the program, its
settings, its certificates and its log ([`main.go`](../server-agent/cmd/agent/main.go)). If WarnHack cannot be reached, it
cleans up all the same. Then open **Settings, Agents** in the web app and choose **Revoke**.

These stay behind: the empty folder `/etc/warnhack`, your own settings in `/etc/systemd/system/warnhack-server-agent.service.d/`, if you made any, and
`~/.warnhack/jobs/` of the user who ran background jobs. What WarnHack stored about the server stays in your account
until you delete it there.
