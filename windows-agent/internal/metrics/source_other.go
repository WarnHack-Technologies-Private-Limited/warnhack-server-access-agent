//go:build !windows

package metrics

import (
	"errors"
	"log/slog"
)

// NewCollector exists so the package builds on the development platform. It reports nothing:
// Collect returns nil and the agent skips the tick.
func NewCollector(log *slog.Logger) *Collector {
	return newCollector(unsupportedSource{}, log)
}

type unsupportedSource struct{}

func (unsupportedSource) sample() (rawSample, error) {
	return rawSample{}, errors.New("metrics are only collected on Windows")
}

func (unsupportedSource) user(uint32) string { return "" }
