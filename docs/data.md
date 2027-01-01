# Data

Everything that leaves a machine with an agent on it: what, to where, when, and whether you can avoid it. "WarnHack"
means `terminalapi.warnhack.com`, unless `GATEWAY_URL` says otherwise.

The agents contain no advertising, no usage tracking and no crash reports.

## Terminal content

| How you connect | Keystrokes, output and files pass through WarnHack | Commands you typed are reported | Output for session recording |
|---|---|---|---|
| Cloud mode | Yes | Yes | Kept by the server |
| Local mode, relay | Yes | Yes | Sent by the web app in your browser |
| Local mode, direct | No | Yes | Sent by the web app in your browser |
| Local mode, SSH | No | No, there is no server agent in between | Sent by the web app in your browser |

**Commands you typed.** The server agent reports each command typed in a terminal: the text, the folder, the time and
the exit code. If a command was blocked, it also reports the rule. This happens in every way that uses the server
agent, also in a direct connection ([`spawner.go`](../server-agent/internal/pty/spawner.go)). It has no switch in the
agent.

The agent sends the command as you typed it. **A password in a command line is sent too.** The WarnHack server
replaces what looks like a password before it stores the command, but that is a filter and can miss one. Commands that
bash leaves out of its history, for example with a space in front where `HISTCONTROL` says so, are not reported.

**Session recording** is not a function of the agents. The web app offers it, and it is on unless an organization turns
it off under **Settings, Organization**. Recordings hold output, not keystrokes, and are deleted after 90 days at most.
Text on the screen can contain secrets. Assume that WarnHack can read what it stores. This paragraph describes the
service, not code in this repository.

## Server agent

### When you install the server agent

Sent once to WarnHack, and again if the agent has to register anew with an old shared secret
([`registration.go`](../server-agent/internal/auth/registration.go)):

| What | Why | Optional |
|---|---|---|
| Install token | Links the server to your account | No |
| Host name | Name in the list. Change it with `AGENT_NAME` | Can be changed |
| Version of the agent, and "linux" | To know what the agent can do | No |
| SHA-256 fingerprint of the server's public SSH host key | To recognize a server you added earlier | No switch |
| Public IP address | The same | No switch |
| Organization and server ID | Only if you set them | Yes |

**How it finds the public address.** It asks these, one after the other, and stops at the first answer:

1. `http://169.254.169.254/latest/`, the metadata service of Amazon EC2. It asks for a short-lived token and then only for
   `public-ipv4`.
2. `http://169.254.169.254/metadata/v1/`, the metadata service of DigitalOcean. Only the public IPv4 address.
3. `https://api.ipify.org`, a service on the internet that is not run by WarnHack. It gets an ordinary web request without
   any data about you or the server, but it sees the address the request comes from. That is its answer.

The first two stay inside your cloud provider's network. The agent does not ask for roles, keys or user data. If all
three are blocked, registration goes on without the address.

**In direct mode** the agent repeats steps 1 and 3 each time it connects to WarnHack, to tell it where the direct
listener can be reached. If both fail, it sends the first address of its own network. Set `DIRECT_LISTENER_HOST` to skip
the question ([`connector.go`](../server-agent/internal/tunnel/connector.go)).

### While it runs

| What | To | When | Optional |
|---|---|---|---|
| Agent ID, version, access token | WarnHack | When it connects | No |
| Its certificate, without the private key | WarnHack | When it connects | No |
| How long the agent was without a connection, a word for the cause such as `reset`, `dns` or `timeout`, and how often it tried ([`outage.go`](../server-agent/internal/tunnel/outage.go)) | WarnHack | When it connects again after an interruption | No |
| Sign of life | WarnHack | Every 20 seconds | No |
| [Health figures](#health-figures) | WarnHack | Every 5 seconds | Less often with `METRICS_INTERVAL_SEC` |
| Terminal output, results of commands, files | WarnHack, or the local agent in a direct connection | When somebody uses them | By not using them |
| Commands typed in terminals | WarnHack | After each command | No switch |
| Address, port and certificate fingerprint of the direct listener | WarnHack | When it connects, only in direct mode | Yes |
| Session ID, bytes, duration and state of a direct session | WarnHack | Every minute and at the end, only in direct mode | Yes |
| Question for the newest version, and the download | `terminalapi.warnhack.com`, always | Every hour | The download, with `AUTO_UPDATE=false`. The question only with your own build |
| Outcome of an update that WarnHack asked for | WarnHack | When asked | No |

As with every connection, WarnHack also sees the IP address it comes from.

### Health figures

Time, host name, operating system, processor use and number of cores, memory, size and use of the disk at `/`, load,
uptime, and up to ten processes: number, name, user, processor and memory use. **Not** the arguments of a process
([`collector.go`](../server-agent/internal/metrics/collector.go),
[`procs.go`](../server-agent/internal/metrics/procs.go)).

### What stays on the server

The log at `/var/log/warnhack/server-agent/server-agent.log`. It names sessions, user IDs and paths of downloaded files,
not terminal content or commands. It is cut at about 10 MB, and one older part is kept.

## Local agent

| What | To | When | Optional |
|---|---|---|---|
| Enrolment token and host name | WarnHack | Once, when you install it | No |
| The signed session description, as proof | WarnHack | Every 30 seconds during a session, to ask if it is still allowed | No |
| Keystrokes, output, files | The server directly, or WarnHack's relay | While you use a Local terminal | Yes, see [the ways](how-it-works.md#local-mode) |
| Question for the newest version, and the download | `terminalapi.warnhack.com`, always | 5 minutes after the start, then every hour | The download, with `AUTO_UPDATE=false`. The question only with your own build |
| Agent ID and its key | WarnHack | When you uninstall it, to cancel the enrolment | No |

**SSH passwords and keys.** If you stored them in WarnHack, the WarnHack server decrypts them for a Local terminal and
puts them into the session description. That goes to your browser and from there to the local agent. The description is
signed, not encrypted, so your browser can read it. The local agent does not write them to disk.

**The local agent answers on your computer:** `http://127.0.0.1:7777/health` tells any program on it whether the agent
is enrolled, its ID, and how many sessions are open.

## Windows agent

| What | To | When | Optional |
|---|---|---|---|
| Install token, computer name, Windows version and build, processor type, agent version, abilities | WarnHack | Once, when you install it | The name, with `AGENT_NAME` |
| Agent ID, version, access token, abilities | WarnHack | When it connects | No |
| Sign of life | WarnHack | Every 30 seconds | No |
| Health figures, as above but without load, and with the number of processes | WarnHack | Every 5 seconds | No |
| File lists and files | WarnHack | When somebody uses the file manager | By not using it |
| Picture of the screen, shape of the mouse pointer | WarnHack's relay for remote desktop | During a desktop session | By not using it |
| Clipboard text | The same relay | During a session, **each time** text is copied on the PC | No switch |
| Progress of the session: joining, failed with a reason, ended | WarnHack | During a session | No |
| Encoder, size and number of screens | The relay for remote desktop | During a session | No |

It does not ask for its public address, and it does not contact an update server.

**Windows passwords.** You can store one in WarnHack, so that a session can sign in. WarnHack then sends it to the agent
at the start of a session, inside the encrypted connection. The agent keeps it in memory only and overwrites its copy
when the session ends ([`credential.go`](../windows-agent/internal/rdpsession/credential.go)). Windows itself needs a second
copy for the sign-in, which the agent cannot overwrite.

The log is at `C:\ProgramData\WarnHack\rdp-agent\logs\rdp-agent.log`.

## Every address

For a firewall that lists what is allowed:

| Address | Port | Used by |
|---|---|---|
| `terminalapi.warnhack.com` | 443 | All agents, install scripts, updates |
| The relay for remote desktop. WarnHack sends its address with each session | 443 | Windows agent |
| `api.ipify.org` | 443 | Server agent, may be blocked |
| `169.254.169.254` | 80 | Server agent, may be blocked |
| Your servers | 22, or the SSH port you chose; 9443 in direct mode | Local agent |

WarnHack also sends the address of the relay for Local terminals with each session. If such a terminal fails behind a
strict firewall, look for `relayUrl` in the agent's log.
