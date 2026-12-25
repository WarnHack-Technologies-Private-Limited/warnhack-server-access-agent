#!/usr/bin/env bash
# Writes THIRD_PARTY_NOTICES.md from the modules that are really built into the programs.
# Usage: scripts/third-party-notices.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

modules() { # <folder> <package> <os> <arch>: prints "folder module version directory" for each module used
    (cd "$1" && CGO_ENABLED=0 GOOS="$3" GOARCH="$4" go list -deps \
        -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' "$2" |
        grep . | sed "s|^|$1 |")
}

# The same programs as in scripts/build.sh.
list=$(
    for arch in amd64 arm64; do modules server-agent ./cmd/agent linux "$arch"; done
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
        modules local-agent ./cmd/local-agent "${target%/*}" "${target#*/}"
    done
    modules windows-agent ./cmd/agent windows amd64
)
list=$(sort -u <<<"$list")
goroot=$(cd server-agent && go env GOROOT)

print_file() { # <file>
    printf '\n%s:\n\n~~~text\n' "$(basename "$1")"
    cat "$1"
    [ -z "$(tail -c1 "$1")" ] || echo
    echo '~~~'
}

out=$(mktemp)
trap 'rm -f "$out"' EXIT
{
    cat <<'HEAD'
# Third-party notices

The programs built from this repository contain work of others. This file names it and holds the licences it came with.
It is made by `scripts/third-party-notices.sh` from the modules that are really built in. Do not edit it by hand.

| Module | Version | Used in |
|---|---|---|
HEAD
    awk '{k = $2 " | " $3; if (k in a) a[k] = a[k] ", " $1; else a[k] = $1}
         END {for (k in a) print "| " k " | " a[k] " |"}' <<<"$list" | sort
    echo '| Go standard library and runtime | The version used to build | all |'

    cut -d' ' -f2- <<<"$list" | sort -u | while read -r path version dir; do
        printf '\n## %s %s\n' "$path" "$version"
        found=
        for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS*; do
            [ -f "$f" ] || continue
            found=1
            print_file "$f"
        done
        [ -n "$found" ] || { echo "no licence found for $path" >&2; exit 1; }
    done

    printf '\n## Go standard library and runtime\n'
    print_file "$goroot/LICENSE"
    print_file "$goroot/PATENTS"
} >"$out"
cat "$out" >THIRD_PARTY_NOTICES.md
