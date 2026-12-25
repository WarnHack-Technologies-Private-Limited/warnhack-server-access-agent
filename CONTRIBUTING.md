# Contributing

Bug reports, tests on machines we do not have, corrections to the documents and code are all welcome. Tests of the
[Windows agent](docs/windows-agent.md#what-has-been-tried) on real PCs help most.

**Found a security hole?** Do not open an issue. See [SECURITY.md](SECURITY.md).

## Before you write code

Open an issue first for anything larger than a small fix. The agents talk to a server that is not in this repository, so
a change to the messages between them cannot be made here alone.

## Set up

You need Go 1.26.12 or newer, and Linux with `bash` for the tests.

```bash
./scripts/build.sh dev
for d in server-agent local-agent windows-agent; do (cd "$d" && go vet ./... && go test ./...); done
```

`--version`, the build and the tests do not contact WarnHack. Go itself downloads the libraries. Starting an agent, and
`--register`, contact WarnHack and other addresses, see [data](docs/data.md).

## Rules for a change

- One topic for each pull request. Say what was wrong and how you know that it is fixed.
- Add a test that fails without your change, where that is possible.
- `gofmt -l .` prints nothing, `go vet` and the tests pass. The Windows agent also has to build with
  `GOOS=windows go build ./...`.
- Installed agents keep working. They may be older or newer than the server.
- A check for security is not made weaker for comfort.
- If the agent does, sends or needs something new, change the documents in the same pull request: above all
  [data](docs/data.md), [permissions](docs/permissions.md) and [configuration](docs/configuration.md).
- A new library needs a good reason. Run `./scripts/third-party-notices.sh` afterwards.
- No real tokens, addresses, host names or names of people in code, tests or logs.

What you send is offered under the licence of this repository, the [Apache License 2.0](LICENSE). Send only what you may
offer that way.

If you used an AI tool, that is fine. You are responsible for what you send, so read and test it first.

Be kind. The [code of conduct](CODE_OF_CONDUCT.md) applies.
