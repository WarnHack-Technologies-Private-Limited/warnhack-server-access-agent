# Security model

This page says who is trusted with what, what happens when one part is taken over, and what does not protect you.
Statements about the agents link to the code. The WarnHack server is not in this repository, so statements about it are
marked, and you cannot check them here. We do not claim that the agents were audited by anybody from outside.

## In short

- Installing the server agent means trusting WarnHack's server with root on that machine. The checks in the agent make
  many attacks harder. They do not stop whoever controls that server.
- Installing it does not open a port, so nobody can reach the agent from the internet by scanning for it. One
  [optional setting](#the-direct-listener) changes that.
- If this trust is too much for a machine, do not install the agent there, or [limit it](permissions.md#limit-the-server-agent).

## Who is trusted with what

| Who | Can do | Can read |
|---|---|---|
| WarnHack server | Open root shells, run commands, read and write every file through the server agent. Hold back updates of the agents, but not make its own. Open and close the direct listener | Terminals in Cloud mode and through the relay, files that pass through it, commands typed in terminals, health figures |
| WarnHack relay for remote desktop | Pass on, change or add keyboard and mouse input during a session | The picture, the input and the clipboard text of the session |
| Somebody with access to a server in WarnHack | What the terminal's user can do. That is root by default | The same |
| An AI tool with an API key | Run commands as the same user. Limits and questions are up to the WarnHack server | Output of its commands |
| Local agent | Connect to addresses named in a signed session description. It has no command to run programs or read files on your computer | SSH passwords and keys sent to it for a session, and that terminal |
| Other users on the machine | Nothing through the agent. Its files belong to root, or to SYSTEM and Administrators | Not the credentials |

**Can the relay for remote desktop read the picture? Yes.** The agent sends H.264 video, input and clipboard text
inside a TLS connection that ends at WarnHack. There is no second encryption from the PC to your browser. See
[`relay.go`](../windows-agent/internal/rdpsession/relay.go) and
[`protocol.go`](../windows-agent/internal/media/protocol.go). The relay needs to read only the type of each message, but
nothing technical keeps it from reading the rest.

## What if

### The WarnHack server is taken over

This is the worst case. The attacker can open shells and run commands through every connected server agent, and see
terminals that pass through the server.

What does **not** help:

- **Signatures on commands.** The agent checks them ([`cmdverify.go`](../server-agent/internal/security/cmdverify.go)),
  but it is the server that makes them.
- **Checks in the install scripts.** The scripts come from the same server, so an attacker can take the checks out. This
  is about new installs. To be independent of it, [check by hand](verify-and-build.md#check-a-download).
- **Blocked commands and approvals.** The server decides about both.

What does help:

- **Signed updates.** The agents install only what is signed with a key they know, and that key is not on the server
  ([how](how-it-works.md#the-signature)). So the attacker cannot replace the agents through an update. They can hold back
  new versions, which the agents do not notice. And where terminals are root shells, they do not need an update.
- [`RUN_AS_USER` and `FILE_ALLOWED_DIRS`](permissions.md#limit-the-server-agent) limit shells, commands and files. An
  update can no longer be used to get around them, unless the attacker also has the signing key.
- [`AUTO_UPDATE=false`](configuration.md#turn-automatic-updates-off), if you want to decide about each version yourself.
- [Your own build](verify-and-build.md#build-it-yourself) with the version `dev` never updates itself. Then you have to
  build and install new versions yourself, also when they close a hole.
- Stopping the agent: `sudo systemctl stop warnhack-server-agent`.

### The signing key is stolen

Whoever has it still needs a way to hand out the program, such as WarnHack's server. With both, they can replace every
agent that updates itself, with root rights on Linux servers. The same is true for somebody who can change the code or
the release process at WarnHack. The agents know a second key, kept offline. With it WarnHack can publish a version that
no longer accepts the first. It helps the agents that get it before the attacker's.

### Somebody takes over a WarnHack account

They get what that person has: terminals, files, desktops, and new install commands. The agents cannot tell the
difference.

- The history of typed commands helps to see what happened. It is [not proof](#the-command-history-is-not-proof).
- `RUN_AS_USER` together with `FILE_ALLOWED_DIRS` limits what the account can reach on that server.
- Turn on two-factor login in the web app, and give each person only the servers they need.

### The machine with the agent is taken over

An attacker with root on a server can read the agent's credentials and act as this agent: report false figures and false
output.

- `agent.conf` is encrypted with AES-256-GCM ([`encryption.go`](../server-agent/internal/config/encryption.go)). The key
  lies in `/etc/warnhack/config.key` on the same disk. So this helps when somebody gets a copy of only the first file,
  not against root on the machine and not against a copy of the whole disk. If encryption fails, the agent saves the file
  unencrypted, readable by root only, and writes a warning.
- The certificate's private key, and all credentials of the Windows agent, are not encrypted. File permissions protect
  them.
- What to do: open **Settings, Agents** in the web app and choose **Revoke**. Then clean the machine and install again.

If it is your own computer with the local agent, the attacker can do what you can do there, with or without the agent.

### Somebody controls the network

All connections to WarnHack use TLS, version 1.2 or later, and check the server's certificate against the certificate
authorities of the operating system ([`connector.go`](../server-agent/internal/tunnel/connector.go)). The connection of
the server agent also accepts certificates of WarnHack's own certificate authority, which it got at registration.

- For more, set [`GATEWAY_CERT_FINGERPRINT`](configuration.md#server-agent). The control connection then accepts one exact
  certificate. It works only while the agent can load its own certificate. It does not cover registration, updates or the
  relay, and the agent goes offline when WarnHack gets a new certificate.
- A direct connection from the local agent is accepted only if the server agent shows the certificate whose fingerprint
  is in the signed session description ([`connector.go`](../local-agent/internal/direct/connector.go)).
- **SSH from the local agent:** the server's host key is compared with the fingerprint that WarnHack sent. If WarnHack
  sent none, the local agent **connects without a check** and only writes a warning to its log. If it sent something that
  is not a fingerprint, the connection is refused
  ([`bridge.go`](../local-agent/internal/ssh/bridge.go)).
- Somebody who blocks the connection takes the agent offline. Shells keep running, but you cannot reach them.

### A website attacks the local agent

Any page in your browser can try to connect to `127.0.0.1:7777`.

- The local agent refuses pages from other addresses than `terminal.warnhack.com` and `localhost`. Programs that send no
  origin are let through to the next check ([`security.go`](../local-agent/internal/security/security.go)).
- Then it needs a session description signed with the key of your local agent, valid for a short time
  ([`validator.go`](../local-agent/internal/auth/validator.go)). Without it, no connection is made.
- 10 new connections a minute and 5 at once are allowed.

If the web app itself or the WarnHack server is taken over, it can make the local agent connect to other machines that
your computer can reach, also inside your home or company network.

## What protects the agents

| Protection | Limits | Code |
|---|---|---|
| Files and commands work only on a channel that was opened with a user and enough rights | The agent believes the user name and rights the server sends. It compares organization and server only if `ORG_ID` and `SERVER_ID` are set | [`authz.go`](../server-agent/internal/security/authz.go) |
| To get new credentials, the agent signs a one-time challenge | A server that does not offer a challenge gets only the fingerprint, which is not secret | [`registration.go`](../server-agent/internal/auth/registration.go) |
| Access tokens travel in a header, never in an address. Install tokens do stand in the address of the install command | Your shell may keep the install command in its history | [`connector.go`](../server-agent/internal/tunnel/connector.go) |
| Files on Windows are opened with the rights of the signed-in person, not of SYSTEM | Mouse and keyboard input is sent by SYSTEM, so a remote viewer can also use windows with administrator rights | [`fs_windows.go`](../windows-agent/internal/files/fs_windows.go) |

## The direct listener

It is off by default. When an organization turns on "Direct TLS Mode", the server agent opens port 9443 on all network
addresses. The WarnHack server can turn it on and off while the agent runs, so the setting in the web app decides, not
the machine. Your firewall still has the last word: keep port 9443 closed if you do not want this.

While it is open ([`listener.go`](../server-agent/internal/direct/listener.go)):

- Only TLS. A connection has 5 seconds to name a session that WarnHack announced, and its token is checked with
  WarnHack.
- At most 20 connections may be waiting for that check.
- Port scanners will find the port.

## The command history is not proof

The server agent records commands with a hook in the bash prompt ([`spawner.go`](../server-agent/internal/pty/spawner.go)).
It is made to help honest people remember. Somebody who wants to hide can start another shell, run a script or switch the
hook off, and can write false entries.

[Blocked commands](permissions.md#blocked-commands) use a similar hook and have the same limits.

## Known weak points

1. Agents do not notice when updates are held back.
2. The first install trusts WarnHack's server: the install script, which checks the program, comes from there. It says so
   when it cannot check the signature, and goes on with the checksum. On Windows it never checks the signature.
3. The server agent runs as root by default, and so do the shells it opens.
4. Cloud mode, the relay and remote desktop are not encrypted from end to end.
5. The local agent connects over SSH without checking the host key if WarnHack sent no fingerprint.
6. SSH passwords and keys for a Local terminal pass through your browser on their way to the local agent.
7. On Windows, the one-time token of a desktop session is on the command line of the helper program, where administrators
   of that PC can see it.
8. The Windows agent [has been tried little](windows-agent.md#what-has-been-tried).

Did you find something that is not in this list? Please [report it privately](../SECURITY.md).
