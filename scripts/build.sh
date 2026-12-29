#!/usr/bin/env bash
# Builds every agent into dist/. Usage: scripts/build.sh <version>
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:?usage: scripts/build.sh <version>}"
MODULE=github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent
mkdir -p dist

build() { # <folder> <package> <name> <os> <arch> <ldflags>
    local out="$PWD/dist/$3-$4-$5"
    [ "$4" = windows ] && out="$out.exe"
    (cd "$1" && CGO_ENABLED=0 GOOS="$4" GOARCH="$5" go build -trimpath -buildvcs=false -ldflags "-s -w $6" -o "$out" "$2")
    echo "built $(basename "$out")"
}

for arch in amd64 arm64; do
    build server-agent ./cmd/agent warnhack-server-agent linux "$arch" "-X $MODULE/server-agent/internal/updater.Version=$VERSION"
done
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
    build local-agent ./cmd/local-agent warnhack-local-agent "${target%/*}" "${target#*/}" \
        "-X main.Version=$VERSION -X $MODULE/local-agent/internal/updater.Version=$VERSION"
done
build windows-agent ./cmd/agent warnhack-windows-agent windows amd64 "-X $MODULE/windows-agent/internal/buildinfo.Version=$VERSION"

# The version is part of what gets signed for a release (server-agent/cmd/release-sign).
(cd dist && rm -f checksums.txt.minisig && { echo "# warnhack-agents $VERSION"; sha256sum warnhack-*; } > checksums.txt)
