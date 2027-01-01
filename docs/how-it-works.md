# How it works

Three programs are in this repository. The WarnHack server they talk to is not. Where this page says something about
that server, you cannot check it here.

## The connection

The server agent opens one WebSocket connection over TLS to `https://terminalapi.warnhack.com/ws/agent` and keeps it
open. Everything for that server travels on it: keystrokes, output, files, commands, health figures. The code is in
[`connector.go`](../server-agent/internal/tunnel/connector.go), the message types are in
[`protocol.go`](../server-agent/internal/tunnel/protocol/protocol.go).

- A ping goes out every 20 seconds. After 60 seconds without an answer the agent reconnects.
- If the connection is lost, the agent tries again within a second, then waits longer each time, up to about a minute.
- If the agent hangs for more than 5 minutes, it ends itself, and the service starts it again. Open shells end with it
  ([`watchdog.go`](../server-agent/internal/tunnel/watchdog.go)).
- Shells opened in Cloud mode keep running meanwhile. When the connection is back, WarnHack can pick them up again, with
  up to 64 KB of the last output.
- A shell that got no input for 2 hours is closed.

The Windows agent has a connection of the same kind for files and health figures. The picture takes
[another way](#remote-desktop).

## Registration

1. You create an install command in the web app. It contains a token.
2. The agent sends the token to WarnHack, together with the
   [facts about the machine](data.md#when-you-install-the-server-agent).
3. WarnHack answers with the agent's credentials: an ID, an access token, a certificate and keys.
4. The server agent saves them in `/etc/warnhack/server-agent`.

Note that WarnHack's server makes these keys and sends them to the agent. The agent does not make its own.

The access token is replaced before it expires. If that fails, the server agent proves who it is by signing a
one-time challenge with its private key
([`registration.go`](../server-agent/internal/auth/registration.go)).

## Ways a terminal can take

### Cloud mode

```mermaid
sequenceDiagram
    participant B as Browser or app
    participant W as WarnHack server
    participant A as Server agent
    A->>W: connects and stays connected
    B->>W: open a terminal
    W->>A: request to open a shell
    A->>A: checks the request, starts the shell
    B->>W: keystrokes
    W->>A: keystrokes
    A->>W: output
    W->>B: output
```

No extra software on your computer. The WarnHack server handles the content and can read it.

### Local mode

The [local agent](local-agent.md) runs on your computer and listens only on `127.0.0.1:7777`. The web app in your
browser connects to it and hands it a description of the session, signed by WarnHack. The local agent then tries these
ways, in this order ([`websocket.go`](../local-agent/internal/server/websocket.go)):

```mermaid
flowchart TD
    b["Browser on your computer"] --> l["Local agent<br/>127.0.0.1:7777"]
    l -->|"1. direct, only if turned on"| p["Server agent, port 9443"]
    l -->|"2. relay"| r["WarnHack server"]
    r --> q["Server agent"]
    l -->|"3. SSH"| s["SSH server, usually port 22"]
```

| Way | When | Does the terminal pass through WarnHack? |
|---|---|---|
| Direct | The organization turned on "Direct TLS Mode" and port 9443 can be reached | No |
| Relay | The server has an agent that is online | Yes. The server forwards the bytes. They are not encrypted from end to end |
| SSH | There is no agent, or the other ways failed, and SSH details are stored | No |

In every Local mode, some data still reaches WarnHack. See [data](data.md#terminal-content). "No" is about where the
content travels. It is no protection against somebody who controls the WarnHack server: with the server agent on the
machine, they can open their own shell there.

### Commands from an AI tool

WarnHack Terminal has an MCP server, so that an AI tool can work on your servers. A command from it arrives at the
agent as one message, runs without a terminal, and is answered with the exit code and the output.

- At most 8 such commands run at once, each for 5 minutes at most.
- The answer holds up to 256 KB of output and the same of error output.
- Longer work is started as a background job. It keeps its script and output in `~/.warnhack/jobs` on your server.

## Remote desktop

```mermaid
flowchart LR
    v["Browser"] -->|"HTTPS"| r["WarnHack relay<br/>for remote desktop"]
    s["Agent service<br/>SYSTEM"] -->|"control connection"| w["WarnHack server"]
    s -->|"starts"| h["Helper in the<br/>desktop session"]
    h -->|"video out, input in"| r
```

This is not Microsoft's RDP protocol, and port 3389 is not used. The agent captures the screen, encodes it as H.264
video, and sends it to a relay that forwards it to your browser. Mouse, keyboard and clipboard text come back the same
way. The relay can read all of it: [security model](security-model.md#who-is-trusted-with-what).

## Updates

The server agent and the local agent update themselves ([server](../server-agent/internal/updater/updater.go),
[local](../local-agent/internal/updater/updater.go)):

1. Ask `https://terminalapi.warnhack.com/download/version` for the current version, every hour. The server agent also
   asks 30 seconds after each start.
2. If it is newer, wait until no terminal, command or file transfer is active, but for 24 hours at most. Open terminals
   get a warning 5 minutes before. A release marked as urgent waits only for those 5 minutes.
3. Before that, and again before the download: get `checksums.txt` and its signature, `checksums.txt.minisig`. Go on only
   if the signature was made with one of the [keys in the agent](../server-agent/internal/relsig/keys.go), and the signed
   list is for exactly the version from step 1.
4. Download the program and compare its SHA-256 checksum with the signed list.
5. Start the new program once with `--version`, to see that it runs and is the right version.
6. Replace the old program and restart.

The server agent also keeps the old program. If the new one starts three times without a stable connection, or has none
after 15 minutes, it puts the old one back ([`rollback.go`](../server-agent/internal/updater/rollback.go)).

An administrator of WarnHack can ask all agents to look for an update right away. The server agent then does not wait
for open terminals.

With [`AUTO_UPDATE=false`](configuration.md#turn-automatic-updates-off) the agents do none of this, also not when asked.
They only write to their log that there is a new version.

### The signature

The program and the checksum come from the same server, so a checksum alone finds a damaged download, not a replaced one.
That is what the signature is for ([`relsig.go`](../server-agent/internal/relsig/relsig.go)):

- The private key is not on the server that hands out the programs. Somebody who takes over only that server cannot make
  an update that the agents accept.
- The version is in the signed list, so an old release cannot be handed out as a new one.
- If the signature is missing or wrong, or the program was built without a key, nothing is installed. The agent keeps
  running and writes an error to its log.
- Agents before 4.38.0 do not check signatures. For them, the update to a version that does is one more without.

What it does not do is in the [security model](security-model.md#the-warnhack-server-is-taken-over).

The Windows agent does not update itself: [update the Windows agent](windows-agent.md#update). Neither does the local
agent on Windows: it writes to its log that there is a new version, see [local agent](local-agent.md#windows).
