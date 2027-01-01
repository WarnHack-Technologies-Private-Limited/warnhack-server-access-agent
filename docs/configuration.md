# Configuration

You normally need none of this. The install script sets what is necessary.

Settings are environment variables. They win over the configuration file. A value that is empty or not a number is
ignored.

## Server agent

Set them in the service, then restart it:

```bash
sudo systemctl edit warnhack-server-agent
sudo systemctl restart warnhack-server-agent
```

```ini
[Service]
Environment=RUN_AS_USER=deploy
```

The code is in [`config.go`](../server-agent/internal/config/config.go).

| Variable | Default | Meaning |
|---|---|---|
| `RUN_AS_USER` | empty, which means `root` | User for terminals, commands and the file manager |
| `FILE_ALLOWED_DIRS` | empty, which means everything | Folders the file manager may open, separated by `:` |
| `MAX_CHANNELS` | `10` | Terminals open at the same time, 1 to 100 |
| `MAX_PER_USER` | `3` | The same for one WarnHack user. `0` does not mean "no limit", it leaves the limit at 3 |
| `METRICS_INTERVAL_SEC` | `5` | Seconds between health figures. Below 1 means 5 |
| `UPDATE_INTERVAL_HOURS` | `1` | Hours between checks for updates. `0` means 1, not "never". The agent also checks 30 seconds after each start |
| `AUTO_UPDATE` | `true` | `false` [turns automatic updates off](#turn-automatic-updates-off) |
| `KEEP_TERMINALS` | `false` | `true`: an update leaves terminals in Cloud mode open. Still being tested, so leave it off where you need the server |
| `AGENT_NAME` | host name | Name sent at registration |
| `GATEWAY_URL` | `https://terminalapi.warnhack.com` | Address of the WarnHack server. Updates do not follow it |
| `GATEWAY_CERT_FINGERPRINT` | empty | SHA-256 fingerprint of the server's certificate. If set, the control connection accepts no other |
| `ORG_ID`, `SERVER_ID` | empty | If set, the agent refuses sessions meant for another organization or server |
| `DIRECT_LISTENER_ENABLED` | `false` | Opens the direct listener at the start. WarnHack can still switch it on and off |
| `DIRECT_LISTENER_PORT` | `9443` | Port for the start. WarnHack names the port when it switches the listener on |
| `DIRECT_LISTENER_HOST` | empty, found automatically | Address that local agents should use |
| `LOG_PATH` | `/var/log/warnhack/server-agent/server-agent.log` | File the agent keeps small. The service decides where the log is written |
| `CONFIG_PATH` | `/etc/warnhack/server-agent/agent.conf` | Configuration file |
| `CLIENT_CERT_PATH` | `/etc/warnhack/server-agent/certs/client.pem` | Certificate of the agent |
| `CLIENT_KEY_PATH` | `/etc/warnhack/server-agent/certs/client-key.pem` | Its private key |
| `CA_CERT_PATH` | `/etc/warnhack/server-agent/certs/ca.pem` | WarnHack's own certificate authority |
| `INSTALL_TOKEN` | empty | Token for `--register`. Not saved |

Set by registration, and not for you to change: `AGENT_ID`, `AGENT_TOKEN` (also `REGISTRATION_TOKEN`),
`REGISTRATION_SECRET`, `COMMAND_SIGNING_KEY`. `DEFAULT_SHELL` and `CERT_FINGERPRINT` are read but have no effect: terminals
always use `bash`.

Not adjustable: 2 hours until a terminal without input is closed, 8 commands at once, 5 minutes for each.

### How settings are saved

After registration the agent writes its whole configuration to `agent.conf`, encrypted, and does so again each time it
gets a new access token. That includes values from environment variables.

- You cannot edit the file by hand any more. Use environment variables.
- **Removing a variable does not bring back the default**, because the saved value stays. Set the value you want instead,
  such as `RUN_AS_USER=root`. `FILE_ALLOWED_DIRS` is an exception: it is never saved, so removing the line is enough.
- `sudo warnhack-server-agent --status` marks settings that come from the saved file with "saved".

### Commands

| Command | What it does |
|---|---|
| `warnhack-server-agent --version` | Shows the version |
| `sudo warnhack-server-agent --update` | Installs a newer version now, if there is one, and restarts the agent. This closes terminals opened through WarnHack |
| `warnhack-server-agent --verify <file>` | Checks that a downloaded program is from WarnHack, see [verify and build](verify-and-build.md#check-a-download) |
| `sudo warnhack-server-agent --status` | Shows the ID, whether the agent runs, and the settings in effect with their origin |
| `sudo INSTALL_TOKEN=... warnhack-server-agent --register` | Registers the server. A running agent uses the new registration after its next restart |
| `sudo warnhack-server-agent --uninstall` | Removes the agent, see [server agent](server-agent.md#uninstall) |

### Turn automatic updates off

For the server agent, in `sudo systemctl edit warnhack-server-agent`, then restart it:

```ini
[Service]
Environment=AUTO_UPDATE=false
```

Or from the start, with the install command: `... | sudo AUTO_UPDATE=false bash`. The agent saves the setting when it
registers.

For the local agent on Linux use `systemctl --user edit warnhack-local-agent`, on macOS the file named
[below](#local-agent).

- **Off means off.** Nothing is installed by itself: not after 24 hours, not when WarnHack marks a release as urgent, and
  not when WarnHack asks all agents to update.
- The agent still asks for the current version every hour, and writes to its log once when there is a new one, with
  `urgent=true` if it is.
- **You are now the one who closes holes.** Only the newest version gets fixes, see the [security policy](../SECURITY.md).
- To update: `sudo warnhack-server-agent --update`, or `warnhack-local-agent --update` without `sudo`. It ends with 0 if
  the newest version is installed, and with another number if something went wrong. It checks the signature like an
  automatic update.
- To install a certain version with Ansible or in CI, take the program, `checksums.txt` and `checksums.txt.minisig` of
  that version, check them with [`--verify`](verify-and-build.md#check-a-download), put the program in place and restart
  the service.
- Only `true`, `1`, `yes` and `on` turn it on. Anything else counts as off. For the server agent, removing the line is not
  enough, see [how settings are saved](#how-settings-are-saved): set `AUTO_UPDATE=true`.

## Local agent

On Linux: `systemctl --user edit warnhack-local-agent`, then `systemctl --user restart warnhack-local-agent`. On macOS, add
them to `EnvironmentVariables` in `~/Library/LaunchAgents/com.warnhack.local-agent.plist` and load it again. Running the
installer again replaces that file. The code is in [`config.go`](../local-agent/internal/config/config.go).

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `7777` | Port on `127.0.0.1`. The web app expects 7777 |
| `ALLOWED_ORIGINS` | empty | More web addresses that may connect, separated by commas. `https://terminal.warnhack.com` and pages on `localhost` and `127.0.0.1` always may |
| `MAX_SESSIONS_PER_MINUTE` | `10` | New connections a minute |
| `MAX_CONCURRENT_SESSIONS` | `5` | Sessions at the same time |
| `AUTO_UPDATE` | `true` | `false` [turns automatic updates off](#turn-automatic-updates-off) |
| `USE_TLS` | off | `1` makes it answer with TLS and a certificate it makes itself. The same as `--tls` |
| `GATEWAY_URL` | `https://terminalapi.warnhack.com` | Used to enrol and to uninstall. Updates do not follow it |
| `CONFIG_DIR` | `~/.warnhack/local-agent` | Folder of `agent.json`. The TLS certificate stays in the default folder |
| `ENROLL_TOKEN` | empty | Token for `--enroll`. Not saved |
| `LOCAL_HELPER_SIGNING_SECRET` | empty | Replaces the key from enrolment. For old installations |

`LOG_LEVEL`, `LOG_DIR` and `LOG_PATH` are read but have no effect. The address `127.0.0.1` cannot be changed.

Commands: `--version`, `--enroll`, `--tls`, `--update`, `--verify <file>`, `--uninstall`.

## Windows agent

Set them as system environment variables, then restart the service. The code is in
[`config.go`](../windows-agent/internal/config/config.go).

| Variable | Default | Meaning |
|---|---|---|
| `WARNHACK_BASE_DIR` | `C:\ProgramData\WarnHack\rdp-agent` | Folder for credentials and log. The agent does not protect another folder, you have to |
| `GATEWAY_URL` | `https://terminalapi.warnhack.com` | Address of the WarnHack server |
| `AGENT_NAME` | computer name | Name sent at registration |
| `ORG_ID`, `SERVER_ID` | empty | If set, file access meant for another organization or server is refused |
| `WARNHACK_LOG_LEVEL` | `info` | `debug` writes more |
| `INSTALL_TOKEN` | empty | Token for `--register`. Not saved |

Set by registration: `AGENT_ID`, `AGENT_TOKEN`, `COMMAND_SIGNING_KEY`. They are saved unencrypted in `agent.json`.

Commands, as administrator: `--version`, `--status`, `--register`, `--install-service`, `--uninstall`. The service itself
uses `--service`, `--tray` and `--rdp-helper`.
