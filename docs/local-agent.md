# Local agent

An optional helper on your own computer. With it, a terminal in your browser can reach a server directly instead of
through the cloud, or over SSH when the server has no agent. It listens only on `127.0.0.1:7777`, so other computers
cannot connect to it.

You do not need it for Cloud mode, on a phone, or for Windows desktops.

## When it helps

- A server can be reached from your computer, but not from the internet.
- You want the terminal not to pass through WarnHack's server. This is only so with a
  [direct or SSH connection](how-it-works.md#local-mode), and [some data still goes there](data.md#terminal-content).
- You want less delay.

You do not choose the way yourself: the agent tries direct, then the relay, then SSH. If a server has an agent that is
online, and direct mode is off, a Local terminal takes the relay.

## Install on Linux and macOS

In the web app, open **Settings, Install Agents, Local Agent** and copy the command. Run it **without** `sudo`:

```bash
curl -fsSL "https://terminalapi.warnhack.com/install/local-agent?token=YOUR_TOKEN" | bash
```

The token is good for ten minutes. The script puts everything in your home folder:

| Path | Content |
|---|---|
| `~/.warnhack/bin/warnhack-local-agent` | The program |
| `~/.warnhack/local-agent/agent.json` | ID and key, not encrypted, readable only by you |
| `~/.warnhack/local-agent/logs/local-agent.log` | Log |
| `~/.config/systemd/user/warnhack-local-agent.service` | Start on Linux |
| `~/Library/LaunchAgents/com.warnhack.local-agent.plist` | Start on macOS |

It also adds `~/.warnhack/bin` to the `PATH` in your shell's settings. On Linux it turns on "linger", so that the agent
also runs while you are signed out. The script checks the checksum of the program, and the signature if `minisign` or OpenSSL 3 is
there. macOS has neither by itself; the script then says that it did not check the signature. You can
[do that yourself](verify-and-build.md#check-a-download).

Is it running?

```bash
curl http://127.0.0.1:7777/health
```

## Windows

The program runs on Windows, but there is no installer and no automatic start. We have no record of a test on a Windows
PC. Get `warnhack-local-agent-windows-amd64.exe` from a [download](verify-and-build.md#check-a-download) or
[build it](verify-and-build.md#build-it-yourself). Copy the token out of the install command and run in PowerShell:

```powershell
$env:ENROLL_TOKEN = "YOUR_TOKEN"
.\warnhack-local-agent-windows-amd64.exe --enroll
Remove-Item Env:ENROLL_TOKEN
.\warnhack-local-agent-windows-amd64.exe
```

It does not update itself on Windows, but writes to its output that there is a new version. Then close it, and in the
folder with the program run:

```powershell
.\warnhack-local-agent-windows-amd64.exe --update
.\warnhack-local-agent-windows-amd64.exe
```

This has not been tried on a Windows PC either.

## Uninstall

```bash
warnhack-local-agent --uninstall
```

This cancels the enrolment, removes the automatic start, and deletes the program, key and log
([`main.go`](../local-agent/cmd/local-agent/main.go)). Remove the line with `~/.warnhack/bin` from `~/.bashrc` or
`~/.zshrc` yourself. "Linger" stays on; `loginctl disable-linger` turns it off, if nothing else needs it.

On Windows, close the program, then delete it and the folder `.warnhack` in your user folder. Then choose **Revoke** under
**Settings, Agents** in the web app.
