# WarnHack server access agent: reach your servers from a browser, without opening ports

[![Check](https://github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/actions/workflows/check.yml)

These are the programs that connect your own machines to [WarnHack Terminal](https://terminal.warnhack.com), a web
based terminal with an Android app. Install the agent on a Linux server and you can open a shell on it from a browser,
move files, see its load, and let an AI tool run commands on it. The agent calls out to WarnHack, so the server needs
no open SSH port and no VPN.

For people who run a few servers or many, at home, in the cloud or behind a router they do not control.

```mermaid
flowchart LR
    you["You<br/>browser or Android app"]
    ai["AI tool<br/>through MCP"]
    wh["WarnHack server<br/>(not in this repository)"]
    srv["Linux server<br/>server-agent"]
    win["Windows PC<br/>windows-agent"]

    you -->|HTTPS| wh
    ai -->|HTTPS| wh
    srv -->|"calls out, HTTPS"| wh
    win -->|"calls out, HTTPS"| wh
```

The agent opens the connection and keeps it open. WarnHack sends your keystrokes down that connection and gets the
output back. More pictures, and the way that does not pass through WarnHack, are in
[how it works](docs/how-it-works.md).

> **Know this before you install.** The server agent runs as root. In Cloud mode the terminal passes through
> WarnHack's server, which can read it. Whoever controls that server can send commands to your agents. Updates
> are installed only if WarnHack signed them, and you can [turn them off](docs/configuration.md#turn-automatic-updates-off).
> The [security model](docs/security-model.md) says what protects you, and what does not.

## The three agents

| Agent | Runs on | What it does |
|---|---|---|
| [server-agent](docs/server-agent.md) | Linux, x86-64 and ARM64 | Shells, commands, files and health figures for one server |
| [local-agent](docs/local-agent.md) | Your own computer: Linux, macOS, Windows | Optional. Connects your browser to a server by a shorter way, or over plain SSH |
| [windows-agent](docs/windows-agent.md) | Windows 10 (1809 or later), 11, Server 2019 or later, x86-64 | Browser remote desktop, files and health figures. **Early:** [what has been tried](docs/windows-agent.md#what-has-been-tried) |

## What you can do with it

- **Use a terminal in the browser** or on your phone. A shell survives a lost connection, and you get back to it.
- **Upload, download, rename and delete files.**
- **See health figures:** processor, memory, disk, load, uptime and the ten busiest processes.
- **Let an AI tool work on your servers.** WarnHack Terminal has an MCP server. Its commands reach your machine through
  the same agent. The WarnHack server can hold a risky command until a person approves it.
- **See and control a Windows desktop** in a browser tab. The person at the PC sees who is looking.
- **Block commands** and keep a history of the commands people typed. Both have
  [limits you should know](docs/permissions.md#blocked-commands).

## Install

You need an account at [terminal.warnhack.com](https://terminal.warnhack.com). The web app makes the install command
for you, with a token that belongs to your account. The commands below show what it looks like.

**Linux server.** Open **Settings, Install Agents, Server Agent** in the web app, then run on the server:

```bash
curl -fsSL "https://terminalapi.warnhack.com/install/server-agent?token=YOUR_TOKEN" | sudo bash
```

It needs systemd, `curl`, `bash` and `su`.

**Your own computer** (Linux or macOS, optional). Open **Settings, Install Agents, Local Agent**. Run it without `sudo`:

```bash
curl -fsSL "https://terminalapi.warnhack.com/install/local-agent?token=YOUR_TOKEN" | bash
```

**Windows PC.** Open **Servers**, add a server and choose Windows. Then, in PowerShell as administrator:

```powershell
irm "https://terminalapi.warnhack.com/install/windows-agent?token=YOUR_TOKEN" | iex
```

Do you want to read the script first? You should. Save it, look at it, then run it:

```bash
curl -fsSL "https://terminalapi.warnhack.com/install/server-agent?token=YOUR_TOKEN" -o install.sh
less install.sh
sudo bash install.sh
```

The scripts check the checksum of the program and, on Linux and macOS, its signature if `minisign` or OpenSSL 3 is
there. But the script itself comes from WarnHack's server. [Verify and build](docs/verify-and-build.md) shows how to
check without it.

## Uninstall

| Agent | Command |
|---|---|
| Server agent | `sudo warnhack-server-agent --uninstall` |
| Local agent | `warnhack-local-agent --uninstall`, without `sudo` |
| Windows agent | See [remove the Windows agent](docs/windows-agent.md#uninstall): the command removes the service, you delete the folder |

Run it over SSH or at the machine, not in a terminal opened through WarnHack: stopping the agent closes that terminal.
Each agent's page says what stays behind.

## Read more

| Page | For |
|---|---|
| [How it works](docs/how-it-works.md) | The connections and the ways a terminal can take |
| [Security model](docs/security-model.md) | Who is trusted with what, and what happens when one part is taken over |
| [Permissions](docs/permissions.md) | Every right the agents have, and how to limit it |
| [Data](docs/data.md) | Everything that leaves the machine, where it goes and when |
| [Configuration](docs/configuration.md) | Every setting and its default |
| [Verify and build](docs/verify-and-build.md) | Check a download, or build it yourself |
| [Troubleshooting](docs/troubleshooting.md) | When something does not work |
| [Changelog](CHANGELOG.md) | What changed |
| [Contributing](CONTRIBUTING.md) | How to help |
| [Security policy](SECURITY.md) | How to report a hole |

## Questions

### Do I need to open a port?

No. The agents call out to WarnHack over HTTPS, port 443. You can close port 22 to the internet if you want to. Keep
another way in, such as your provider's console, in case the agent is offline.

There is one exception, and it is off by default. An organization can turn on "Direct TLS Mode". Then the server
agent listens on port 9443, and you have to open that port for it to be of use.

### Is this SSH?

Not when you use the server agent. It starts a login shell on the server by itself, so no SSH server has to run. The
local agent can also use real SSH, for servers that have no server agent.

### Does it run as root, and why?

The server agent does. It starts login shells for other users with `su`, which only root can do without a password.
Terminals are root shells too, unless you set [`RUN_AS_USER`](docs/permissions.md#limit-the-server-agent). The local
agent runs as you and refuses to be installed as root. The Windows agent is a service that runs as SYSTEM.

### Can WarnHack see my terminal?

In Cloud mode, yes. Your keystrokes and the output pass through WarnHack's server, and it can read them. The same is
true for a Local terminal that takes the relay, and for the picture of a remote Windows desktop. All of them are
encrypted on the network, but not from one end to the other.

A Local terminal that connects directly does not pass through the server. Two things still reach it: the server agent
reports the commands you type, and the web app sends the output if session recording is on for your organization. See
[data](docs/data.md#terminal-content). And whoever controls the server does not need your terminal: they can open their
own root shell through the agent.

### What does it send?

What you see in the terminal, health figures every 5 seconds, and the commands typed in terminals. At registration it
also sends the host name, the public address and the fingerprint of the server's SSH host key. To learn its public
address it may ask `api.ipify.org`. There is no advertising or usage tracking in the agents. The full list is in
[data](docs/data.md).

### How do I remove it?

One command, see [uninstall](#uninstall). If the machine is gone or you no longer trust it, open
**Settings, Agents** in the web app and choose **Revoke**.

### Can I host the server myself?

Yes, with a licence. The full WarnHack Terminal can run on your own servers, and the licence includes updates.
[Talk to our sales team](https://warnhack.com/contact) about it.

The WarnHack server, the web app and the relay for remote desktop are not open source and are not in this repository.
The agents, as published here, connect to the hosted service at terminal.warnhack.com and update from it. Changing
`GATEWAY_URL` alone does not give you a server of your own.

### Is it malware? The name warns of hacks

No. The name means a warning against being hacked. But do not take our word for it: a program that gives remote access
as root is exactly what an attacker would want, and a virus scanner may say so. That is why the code is here. Only
install it on machines you own or may manage. If you find it on a machine and did not put it there, ask who runs that
machine, and [remove it](#uninstall).

### Does it update itself?

The server agent and the local agent do. They look for a new version every hour and wait, for 24 hours at most, until
no terminal is open. They install only what WarnHack signed. `AUTO_UPDATE=false`
[turns it off](docs/configuration.md#turn-automatic-updates-off), for example if you use Ansible. The Windows agent does
not update itself. See [updates](docs/how-it-works.md#updates).

### Can an AI delete my server?

It can run commands with the same rights as your terminals, so think about which servers you give it. The agent does
not judge commands from an AI. Asking you before a risky command is done by the WarnHack server, which is not in this
repository. Use a key that is limited to certain servers, and [limit the agent](docs/permissions.md#limit-the-server-agent).

## Build and test

You need Go 1.26.12 or newer. No C compiler is needed.

```bash
./scripts/build.sh dev      # all programs, into dist/, with checksums
for d in server-agent local-agent windows-agent; do (cd "$d" && go vet ./... && go test ./...); done
```

Use the version name `dev` for your own builds. A program whose version is three numbers, such as `4.0.0`, replaces
itself with the published one if that is newer and signed. Details are in [verify and build](docs/verify-and-build.md).

## Name

The name "WarnHack" and the logo are not part of what you may reuse. See [TRADEMARKS.md](TRADEMARKS.md).
The agents contain work of others, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
