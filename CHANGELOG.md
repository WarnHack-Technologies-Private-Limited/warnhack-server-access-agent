# Changelog

Changes that matter to people who run the agents. The three agents share one version number.

This repository begins with 4.37.0. Earlier versions were developed elsewhere and are not described here.

## 4.40.0 (30 December 2026)

- The agents work as before
- The server agent can install an update without closing terminals. This is switched off and still being tested, see
  [`KEEP_TERMINALS`](docs/configuration.md#server-agent)
- New here on GitHub with this release, and described under 4.39.0 in the changelog: large downloads that go on after a
  lost connection, and a quicker return after an interruption

## 4.39.0 (30 December 2026)

There is no release of this version on GitHub. Its changes are in 4.40.0.

**Server agent**

- Large downloads are sent in parts. They go on after a lost connection, and terminals stay quick meanwhile
- If a file is replaced during the download, there is a message instead of a mixed-up file
- The agent is back sooner after a short interruption, and [tells WarnHack how long it was away and why](docs/data.md#while-it-runs)
- It renews its access token for as long as a connection lasts. Before, it did so only once
- It restarts itself if its connection hangs for more than 5 minutes
- In direct mode, one address can no longer use up all the places for new connections, and the log names scanners once an hour

**Windows agent**

- Downloads in parts, as above. Not tried on a real Windows PC

## 4.38.1 (29 December 2026)

- The agents work as before. This is the first update that agents of version 4.38.0 install only because it is signed
- Links in the text of a release on GitHub work now

## 4.38.0 (29 December 2026)

**Server agent and local agent**

- Updates are signed. An agent installs a new version only if its list of checksums was signed by WarnHack for that version.
  [How it works](docs/how-it-works.md#the-signature)
- `AUTO_UPDATE=false` [turns automatic updates off](docs/configuration.md#turn-automatic-updates-off)
- `--update` installs a new version by hand, `--verify` checks a program you downloaded
- The install scripts check what they download. The one for Windows checks the checksum only
- The local agent on Windows never managed to update itself, although the documents said so. It now tells you that there
  is a new version, and `--update` installs it. Not tried on a Windows PC

**This repository**

- A tag builds the programs here, signs them and records from which commit they were made
- Known holes in Go and the libraries are looked for with each change and every week

## 4.37.0 (25 December 2026)

What the agents do in this version.

**Server agent (Linux)**

- Opens login shells, runs single commands, transfers files and sends health figures over one outgoing connection
- Shells opened in Cloud mode survive a lost connection
- Can run terminals as another user (`RUN_AS_USER`),
  with that user's rights in the file manager too, and limit the file manager to folders (`FILE_ALLOWED_DIRS`)
- Can block commands in terminals, as a help against mistakes, and reports commands that were typed
- Gets new credentials by itself when the old ones end
- Updates itself. Waits for open terminals, for 24 hours at most, warns 5 minutes before, and goes back to the version
  before if the new one cannot connect

**Local agent (Linux, macOS, Windows)**

- Connects the browser to a server directly, through the relay, or over SSH
- Transfers files over SSH
- Updates itself when no terminal is open, after 24 hours at the latest

**Windows agent (early)**

- Remote desktop in the browser, with keyboard, mouse, clipboard text, several screens and Ctrl+Alt+Del
- Files with the rights of the signed-in person, and health figures
- Shows an icon, and a red bar while somebody is connected
- Renews its access token and closes its folder to other users of the PC. Neither has been tried on a real Windows PC
- Does not update itself

**Known limits:** see the [weak points](docs/security-model.md#known-weak-points).
