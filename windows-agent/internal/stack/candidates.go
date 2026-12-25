package stack

import (
	"fmt"
	"sort"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/windows-agent/internal/capture"
)

// Candidate is one capture stack this program was built with.
type Candidate struct {
	// Name is stable and used in metrics and logs.
	Name string

	// Description is one line for a human reading measurement output.
	Description string

	// New builds an unstarted stack. Whether it works on this host is only known after Start,
	// which is why this cannot report availability by itself.
	New func() capture.Stack
}

// registry is populated by the per-platform files, so a non-Windows build reports no candidates
// rather than candidates that cannot run.
var registry = map[string]Candidate{}

func register(c Candidate) { registry[c.Name] = c }

// Candidates returns every registered candidate, ordered by name so measurement output is stable
// across runs and diffable.
func Candidates() []Candidate {
	out := make([]Candidate, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns a candidate by name.
func Get(name string) (Candidate, error) {
	c, ok := registry[name]
	if !ok {
		names := make([]string, 0, len(registry))
		for n := range registry {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) == 0 {
			return Candidate{}, fmt.Errorf("no capture stacks are available on this platform")
		}
		return Candidate{}, fmt.Errorf("unknown capture stack %q; available: %v", name, names)
	}
	return c, nil
}

// New builds a stack by name.
func New(name string) (capture.Stack, error) {
	c, err := Get(name)
	if err != nil {
		return nil, err
	}
	return c.New(), nil
}
