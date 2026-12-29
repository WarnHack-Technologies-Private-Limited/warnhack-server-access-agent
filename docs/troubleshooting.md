# Troubleshooting

## Server agent

Look at the log first:

```bash
sudo systemctl status warnhack-server-agent
sudo tail -n 50 /var/log/warnhack/server-agent/server-agent.log
```

`journalctl` does not show these lines, because the service writes to the file.

| What you see | Reason and remedy |
|---|---|
| `Registration failed` | The token is older than an hour or was used before. Create a new install command |
| `Another instance is already running` | You started the program by hand while the service runs. Use `sudo systemctl restart warnhack-server-agent` instead |
| `Agent is not registered` | Registration did not finish. Create a new install command and run it |
| `gateway rejected the agent credentials` | The agent was revoked, or was away for a long time. It tries to get new credentials by itself, later only about every 15 minutes. If it stays like this, install it again |
| `Connection lost, reconnecting` again and again | A firewall or proxy in between. The server must reach `terminalapi.warnhack.com` on port 443, and WebSockets must get through. Try `curl -sI https://terminalapi.warnhack.com/download/checksums.txt` |
| `Command signature verification FAILED` | Often a wrong clock. The agent accepts a difference of 5 minutes. Check with `timedatectl` |
| `per-user session limit reached` | Three terminals for each person. Close one, or raise [`MAX_PER_USER`](configuration.md#server-agent) |
| `certificate pinning: fingerprint mismatch` | You set `GATEWAY_CERT_FINGERPRINT` and the server's certificate changed. Find out why, then set the new fingerprint. An empty value does not remove it, see [how settings are saved](configuration.md#how-settings-are-saved) |
| `An update is not installed, because it is not from WarnHack or not complete` | The signature is missing or wrong. The agent keeps its version and looks again after an hour. For some minutes this can happen while a new version is being published. If it stays, please [tell us](../SECURITY.md) |
| `A new version is available. It is not installed automatically` | You turned [automatic updates](configuration.md#turn-automatic-updates-off) off. Run `sudo warnhack-server-agent --update` |
| `decrypt config` | `/etc/warnhack/config.key` does not fit `agent.conf`. Remove `agent.conf` and install again |

**A file in `/tmp` is missing.** The service has its own `/tmp`. See [good to know](server-agent.md#good-to-know).

**The terminal opens and closes at once.** The user in `RUN_AS_USER` does not exist, may not sign in, or `bash` is not
installed. Try `sudo su - <user> -c bash`.

**The terminal closed by itself.** After 2 hours without input, or because of an update. An update warns 5 minutes
before.

**`RUN_AS_USER` is still active after I removed it.** Settings are [saved](configuration.md#how-settings-are-saved). Set
`RUN_AS_USER=root`.

**The file manager says "access denied".** The folder is not in `FILE_ALLOWED_DIRS`, or the user in `RUN_AS_USER` may not open it.

**A new version broke something.** The version before is kept as `/usr/local/bin/warnhack-server-agent.bak` after an
update. The agent goes back by itself if the new one cannot connect.

## Local agent

```bash
curl http://127.0.0.1:7777/health
tail -n 50 ~/.warnhack/local-agent/logs/local-agent.log
```

| What you see | Reason and remedy |
|---|---|
| No answer from `/health` | It is not running. Linux: `systemctl --user restart warnhack-local-agent`. macOS: `launchctl kickstart -k gui/$(id -u)/com.warnhack.local-agent` |
| `Agent not enrolled` | The token is older than ten minutes. Create a new install command |
| `Failed to bind` | Another program uses port 7777. Find it with `ss -ltnp` on Linux or `lsof -i :7777` on macOS |
| `Invalid config: ... expired` | The clock of your computer is wrong |
| `Rejected non-localhost origin` | A page from another address tried to connect. If it is yours, see [`ALLOWED_ORIGINS`](configuration.md#local-agent) |
| `SSH host key mismatch` | The server has another host key than before. It may have been installed again, or somebody is in between. Find out before you go on |
| `Host key verification skipped` | WarnHack sent no fingerprint for this server, so it [was not checked](security-model.md#somebody-controls-the-network) |

## Windows agent

In PowerShell as administrator:

```powershell
Get-Service WarnHackWindowsAgent
& "$env:ProgramData\WarnHack\rdp-agent\warnhack-windows-agent.exe" --status
Get-Content "$env:ProgramData\WarnHack\rdp-agent\logs\rdp-agent.log" -Tail 50
```

| What you see | Reason and remedy |
|---|---|
| `unsupported-platform` | Windows is too old, or not x86-64. See [requirements](windows-agent.md#requirements) |
| `token-rejected` | The token is older than an hour or was used before |
| `service ... is already installed` | [Update by hand](windows-agent.md#update), or uninstall first |
| `registered: false` although it works | Run the command as administrator. Others may not read the credentials |
| `can verify: false` | The agent has no key to check requests and refuses desktop sessions. Uninstall and install again |
| No files in the file manager | Nobody is signed in to Windows. The file manager uses the rights of the signed-in person |
| `capture-failure` | The agent found no desktop to show, or lost it. Look in the log for the reason |

## Still stuck?

Open an issue with the version of the agent, the operating system and the lines of the log. **Remove tokens, addresses,
host names and user names first.** If it could be a security hole, [report it privately](../SECURITY.md) instead.
