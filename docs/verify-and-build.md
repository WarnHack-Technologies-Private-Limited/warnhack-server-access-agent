# Verify and build

## What you can check today

- That the program you downloaded is the one WarnHack published, not a damaged one. The checksum comes from the same
  server as the program, so this does **not** prove that the server was not taken over.
- That the code here does what it says: read it, and build your own program.

What you cannot check yet:

- **A signature.** There is none.
- **That the published program was built from this code.** We have not published the way the current ones were built, and
  this repository was made after them. Do not expect your build to have the same checksum.

## Check a download

Programs and their checksums are at `https://terminalapi.warnhack.com/download/`:

| Program | For |
|---|---|
| `warnhack-server-agent-linux-amd64`, `-linux-arm64` | Linux server |
| `warnhack-local-agent-linux-amd64`, `-linux-arm64` | Your computer with Linux |
| `warnhack-local-agent-darwin-amd64`, `-darwin-arm64` | Your computer with macOS |
| `warnhack-local-agent-windows-amd64.exe`, `warnhack-windows-agent-windows-amd64.exe` | Windows |

On Linux:

```bash
curl -fsSLO https://terminalapi.warnhack.com/download/warnhack-server-agent-linux-amd64
curl -fsSLO https://terminalapi.warnhack.com/download/checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

On macOS use `shasum -a 256 <file>`, on Windows `Get-FileHash <file>`, and compare with the line in `checksums.txt`.

A server agent that is already installed:

```bash
sha256sum /usr/local/bin/warnhack-server-agent
curl -fsSL https://terminalapi.warnhack.com/download/checksums.txt | grep server-agent
```

They differ if a newer version was published and not installed yet.

## Build it yourself

You need Git and Go 1.26.12 or newer. No C compiler is needed. Clone this repository, then:

```bash
./scripts/build.sh dev
```

All programs and a `checksums.txt` are then in `dist/`. You can build all of them on one computer, also those for macOS
and Windows.

**Use the version name `dev`.** A program with this version never updates itself. The same is true for every name that
is not three numbers. With a name such as `4.0.0`, the server and local agents find a newer version at WarnHack and
replace your build with the published program.

Two builds of the same code with the same version name and the same version of Go give the same files. The script leaves
out paths and times. You can compare your result with that of somebody else.

## Install your own build

Server agent. Use the install script first, so that the service and the registration exist, then swap the program:

```bash
sudo systemctl stop warnhack-server-agent
sudo install -m 755 dist/warnhack-server-agent-linux-amd64 /usr/local/bin/warnhack-server-agent
sudo systemctl start warnhack-server-agent
warnhack-server-agent --version
```

Keep the service file as the install script made it. It gives the agent a temporary folder of its own, which other users
of the machine cannot reach.

Local agent on Linux:

```bash
systemctl --user stop warnhack-local-agent
install -m 755 dist/warnhack-local-agent-linux-amd64 ~/.warnhack/bin/warnhack-local-agent
systemctl --user start warnhack-local-agent
```

You now have to look for new versions and install them yourself, also those that close a hole.

## Test

```bash
for d in server-agent local-agent windows-agent; do (cd "$d" && go vet ./... && go test ./...); done
(cd windows-agent && GOOS=windows go build ./...)
```

Run them on Linux with `bash` installed. Some tests start real shells. Some skip themselves when the system does not allow
a private mount namespace.

## How the code is arranged

| Folder | Content |
|---|---|
| `server-agent/cmd/agent` | Start, commands, uninstall |
| `server-agent/internal/tunnel` | Connection to WarnHack, all messages |
| `server-agent/internal/security` | Signatures and checks |
| `server-agent/internal/pty` | Shells, commands, command history, blocked commands |
| `server-agent/internal/fileops` | Files |
| `server-agent/internal/direct` | Direct listener |
| `server-agent/internal/updater` | Updates and going back |
| `local-agent/internal/server` | Server on `127.0.0.1` for the browser |
| `local-agent/internal/ssh`, `direct` | The ways to a server |
| `windows-agent/internal/control` | Connection to WarnHack |
| `windows-agent/internal/rdpsession` | Desktop sessions |
| `windows-agent/internal/files`, `protect` | Files, and the protection of the agent's folder |
