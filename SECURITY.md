# Security policy

## Report a hole

Please report it privately, not in an issue or a pull request:

1. Open the **Security** tab of this repository on GitHub.
2. Choose **Report a vulnerability**.

Only the maintainers can read it. If the button is missing, open an issue that says only that you want to report a
security problem, without any details, and we will turn the private way on.

Helpful in a report:

- Which agent and version (`--version`), and the operating system
- What an attacker needs, and what they get
- Steps or a small program that shows it
- Whether you told anybody else, and when you plan to publish

There is no reward programme. If you want, we name you when the fix is published.

## Which versions get fixes

Only the newest one. The server agent and the local agent update themselves, unless you
[turned that off](docs/configuration.md#turn-automatic-updates-off). The Windows agent has to be
[updated by hand](docs/windows-agent.md#update).

## What belongs here

The three agents in this repository, their build script and their documentation. If you found a hole in the web app, the
server or the Android app of WarnHack Terminal, you can report it the same way. Their code is not here.

Please test only on machines and accounts that are yours. Do not test against WarnHack's servers in a way that disturbs
others, and do not look at other people's data.

## Known already

The [security model](docs/security-model.md#known-weak-points) lists the weak points we know. A new way to use one of them
is still worth a report. So is a sentence in these documents that is not true.
