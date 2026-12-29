# Windows agent

It shows the desktop of a Windows PC in a browser tab, and gives you its files and health figures. The PC needs no open
port: the agent calls out, like the others.

**This agent is early. Do not make it your only way to an important machine.**

## What has been tried

| | State |
|---|---|
| Finding the right desktop session, capturing the screen, encoding, sending input | Measured on one cloud machine with Windows Server 2022, while the agent was developed. Comments [in the code](../windows-agent/internal/winsession/winsession.go) tell what was found |
| Windows 10, Windows 11, Server 2019, Server 2025 | The agent accepts them. We have no written record of a test |
| Renewing the access token, closing the agent's folder to other users | Compiled for Windows and tested on Linux with stand-ins for the Windows calls. **Not tried on a real Windows PC** |
| Installing and updating by hand with the commands on this page | Not recorded as tested for this version |

The automatic tests run on Linux. They check the logic, not what Windows does with it. If you try it, please
[tell us](../CONTRIBUTING.md) what worked and what did not.

## Requirements

Windows 10 version 1809 or later, Windows 11, or Windows Server 2019 or later, on x86-64
([`platform.go`](../windows-agent/internal/platform/platform.go)). ARM is not supported. On anything else the agent stops
and changes nothing.

## Install

In the web app, open **Servers**, add a server, choose Windows, and copy the command. Run it in PowerShell as
administrator:

```powershell
irm "https://terminalapi.warnhack.com/install/windows-agent?token=YOUR_TOKEN" | iex
```

The token is good for one hour and for one PC. The script creates `C:\ProgramData\WarnHack\rdp-agent`, lets only SYSTEM
and Administrators use it, downloads the program into it, registers the PC, and installs and starts the service
`WarnHackWindowsAgent`. Other users can start the program, which the icon needs, but not read the credentials. It does
not check a checksum.

## What the person at the PC sees

- An icon near the clock: green when connected, grey when reconnecting, amber when the PC has to be registered again, red
  while somebody looks at the desktop.
- A red bar at the top of the screen, with the name of the viewer, for the whole session. On older versions than Windows
  10 2004 the viewer sees the bar too.
- A message when files are moved.

These only inform. They cannot end a session. The icon comes back by itself if somebody closes it. Before anybody signs
in, there is nobody to show them to.

## What it can do

Read the [permissions](permissions.md#windows-agent) before you install it. In short: whoever may open the desktop in
WarnHack can see and do everything the signed-in person can, and can use administrator windows too. The picture,
the input and the clipboard pass through a relay that [can read them](security-model.md#who-is-trusted-with-what).

It has no terminal, and AI tools cannot run commands on Windows through it.

## Look after it

In PowerShell as administrator:

```powershell
$agent = "$env:ProgramData\WarnHack\rdp-agent\warnhack-windows-agent.exe"
& $agent --status
Get-Service WarnHackWindowsAgent
Get-Content "$env:ProgramData\WarnHack\rdp-agent\logs\rdp-agent.log" -Tail 50
```

### Update

The agent does not update itself. The installer does not work on a PC that already has the service. To put a new
version in place:

```powershell
$ErrorActionPreference = "Stop"
$agent = "$env:ProgramData\WarnHack\rdp-agent\warnhack-windows-agent.exe"
Invoke-WebRequest "https://terminalapi.warnhack.com/download/warnhack-windows-agent-windows-amd64.exe" -OutFile "$agent.new" -UseBasicParsing
Get-FileHash "$agent.new"      # compare with the signed checksums.txt, see "Verify and build"
Stop-Service WarnHackWindowsAgent
Move-Item "$agent.new" $agent -Force
Start-Service WarnHackWindowsAgent
```

## Uninstall

In PowerShell as administrator, not in a remote session through WarnHack:

```powershell
& "$env:ProgramData\WarnHack\rdp-agent\warnhack-windows-agent.exe" --uninstall
```

This stops and removes the service, nothing more. To finish:

1. In the web app, open **Settings, Agents** and choose **Revoke**, so that its credentials stop working.
2. Delete the folder with the credentials and the log:

   ```powershell
   Remove-Item -Recurse "$env:ProgramData\WarnHack\rdp-agent"
   ```

3. The agent had turned on a policy that lets services send Ctrl+Alt+Del. If nothing else needs it, set
   `SoftwareSASGeneration` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` back to `0`, or to `2`
   if it allowed ease of access programs before.
