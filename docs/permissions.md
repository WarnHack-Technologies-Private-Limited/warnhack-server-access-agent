# Permissions

What each agent may do on its machine, and how to give it less.

## Server agent

It runs as a systemd service with the user `root`, and refuses to start as anybody else
([`privileges.go`](../server-agent/internal/security/privileges.go)).

| Right | What for | Can it be limited? |
|---|---|---|
| Start login shells with `su - <user>` | Terminals | Yes, `RUN_AS_USER`. Without it, the user is root |
| Run single commands | AI tools and the assistant in the web app | Yes, `RUN_AS_USER`. At most 8 at once, 5 minutes each |
| List, read, write, rename and delete files, change their mode | File manager | Yes, `RUN_AS_USER` and `FILE_ALLOWED_DIRS`. Without `RUN_AS_USER` it works as root |
| Read `/proc`, memory, disk and load | Health figures | Less often with `METRICS_INTERVAL_SEC`, not off |
| Read `/etc/ssh/ssh_host_*_key.pub` | To recognize the server at registration. These are public keys | No |
| Write to `/etc/warnhack`, `/var/log/warnhack` and `/run/warnhack` | Credentials, log, process number, scripts for shells | No |
| Replace `/usr/local/bin/warnhack-server-agent` and restart its service | Updates, only signed ones | [`AUTO_UPDATE=false`](configuration.md#turn-automatic-updates-off) |
| Connect to the internet | [All of these](data.md#every-address) | With your firewall |
| Listen on port 9443 | Direct mode, off by default | With your firewall. See [the direct listener](security-model.md#the-direct-listener) |

Why root? Changing to another user without a password needs it, as it does for an SSH server. The agent has no mode that
runs without root.

### Limit the server agent

This section is about version 4.37 and later. Create settings for the service:

```bash
sudo systemctl edit warnhack-server-agent
```

Add these lines. Replace `deploy` with an existing user, and list the folders the file manager may open:

```ini
[Service]
Environment=RUN_AS_USER=deploy
Environment=FILE_ALLOWED_DIRS=/home/deploy:/srv
```

Then restart, which closes open terminals:

```bash
sudo systemctl restart warnhack-server-agent
```

**`RUN_AS_USER` is the limit that counts.** `FILE_ALLOWED_DIRS` narrows the file manager further. Alone it is no limit,
because the terminal is still a root shell.

What this does and does not do:

- Shells and commands run as `deploy`. If `deploy` may use `sudo`, so may everybody who opens a terminal.
- The file manager stays inside the folders. Links that lead out are refused
  ([tests](../server-agent/internal/fileops/place_test.go)). It has the rights of `deploy`, and new files belong to
  `deploy` ([tests](../server-agent/internal/fileops/identity_test.go)). To change system files, use `sudo` in a terminal.
- It limits people and AI tools. A taken over WarnHack server cannot get around it with an update of its own making,
  because [updates have to be signed](how-it-works.md#the-signature) with a key that is not on that server. Whoever has
  that key can.
- To go back, set `RUN_AS_USER=root`. Removing the line is not enough, see
  [how settings are saved](configuration.md#how-settings-are-saved).

More ways:

- Leave port 9443 closed in your firewall.
- Give access to single servers in the web app, not to all.
- Set `MAX_CHANNELS` and `MAX_PER_USER` to allow fewer terminals.
- Stop the service when you do not need it.

### Blocked commands

An organization can choose to block commands in terminals. It is not on by default. The server agent then checks each
command in the shell before it runs, and refuses those that match ([`spawner.go`](../server-agent/internal/pty/spawner.go),
[tests](../server-agent/internal/pty/spawner_policy_test.go)). This works in Cloud and Local terminals that use the
server agent.

**It is a guard rail against mistakes, not a wall.** It works by comparing text in bash. It does not see what a script or
another program does, somebody who wants to can switch it off, and if a check fails the command is allowed. Terminals
over plain SSH have no such check. The agent does not check commands from AI tools; the WarnHack server does that.

## Local agent

It runs as you, never as root, and needs no special rights.

| Right | What for | Can it be limited? |
|---|---|---|
| Listen on `127.0.0.1:7777` | Your browser connects here. Other computers cannot | The port, with `PORT`. The address is fixed |
| Connect to servers over SSH, and to port 9443 of server agents | Local terminals and files | With your firewall |
| Connect to WarnHack | Enrolment, relay, updates, asking if a session is still allowed | No |
| Write to `~/.warnhack` | Program, key, log | No |
| Start with your computer | systemd user service or launchd | Yes, disable the service |
| Replace its own program | Updates, only signed ones | [`AUTO_UPDATE=false`](configuration.md#turn-automatic-updates-off) |

It has no function that runs a program or reads a file on your computer for a website or for WarnHack. File transfers go
between your browser and the server. But updates replace the program, so you trust whoever holds WarnHack's signing key, as
with any program that updates itself.

On Linux the installer also turns on "linger", so that the service runs while you are signed out. Turn it off with
`loginctl disable-linger`, if nothing else of yours needs it.

## Windows agent

It runs as a service named `WarnHackWindowsAgent` with the account LocalSystem, the most powerful one. It needs that to
start a helper in the desktop session ([`service_windows.go`](../windows-agent/internal/service/service_windows.go)).

| Right | What for | Can it be limited? |
|---|---|---|
| See the screen, also the sign-in screen and administrator prompts | Remote desktop | No |
| Send mouse and keyboard input, also to windows with administrator rights, and Ctrl+Alt+Del | Remote desktop | No |
| Read and write clipboard text during a session | Copy and paste | No |
| Sign in with a Windows name and password, if you stored them in WarnHack | To reach a desktop when nobody is signed in | Do not store a password |
| List, read, write and delete files | File manager | It uses the rights of the signed-in person. Nobody signed in means no files |
| Read processor, memory, disk and processes | Health figures | No |
| Set the policy `SoftwareSASGeneration`, so that services may send Ctrl+Alt+Del | The button for it in the web app | It is set again at each start |
| Change the permissions of its own folder | To keep other users of the PC out | Only for the standard folder |

It cannot open a terminal, run commands for an AI tool, or update itself. It listens on no port.

The person at the PC sees an icon near the clock and, while somebody is connected, a red bar with that person's name.
They cannot end the session with it. To stop everything, stop the service in PowerShell as administrator:
`Stop-Service WarnHackWindowsAgent`.
