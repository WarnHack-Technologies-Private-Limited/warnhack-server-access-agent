// Package buildinfo holds the version stamped into the binary at build time.
package buildinfo

// Version is set at build time via
// -ldflags "-X github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/buildinfo.Version=<v>".
//
// The version this agent reports to the control plane must equal
// the version the binary prints for --version. Both read this variable, so they
// cannot disagree.
var Version = "dev"
