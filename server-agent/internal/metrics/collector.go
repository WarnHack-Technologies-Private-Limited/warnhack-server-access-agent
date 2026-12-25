// Package metrics collects system performance data (CPU, memory, disk, load, processes)
// using gopsutil and returns the results as JSON for streaming to the gateway.
package metrics

import (
	"encoding/json"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
)

// ServerMetrics is the full snapshot sent to the gateway.
type ServerMetrics struct {
	Timestamp   int64      `json:"ts"`
	CPUPercent  float64    `json:"cpu"`
	MemTotal    uint64     `json:"memTotal"`
	MemUsed     uint64     `json:"memUsed"`
	MemPercent  float64    `json:"memPct"`
	DiskTotal   uint64     `json:"diskTotal"`
	DiskUsed    uint64     `json:"diskUsed"`
	DiskPercent float64    `json:"diskPct"`
	LoadAvg1    float64    `json:"load1"`
	LoadAvg5    float64    `json:"load5"`
	LoadAvg15   float64    `json:"load15"`
	Uptime      uint64     `json:"uptime"`
	NumCPU      int        `json:"numCpu"`
	Hostname    string     `json:"hostname"`
	OS          string     `json:"os"`
	TopProcs    []ProcInfo `json:"procs"`
}

// ProcInfo holds info about a single process.
type ProcInfo struct {
	PID  int32   `json:"pid"`
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	User string  `json:"user"`
}

// Collector gathers system metrics.
type Collector struct {
	hostname string
	procs    procSampler

	// The process list costs far more than everything else together, so it is
	// refreshed less often than the rest.
	topProcs   []ProcInfo
	topProcsAt time.Time
}

const procInterval = 15 * time.Second

// NewCollector creates a new metrics collector.
func NewCollector() *Collector {
	h, _ := os.Hostname()
	return &Collector{hostname: h}
}

// Collect gathers a full system metrics snapshot and returns it as JSON bytes.
func (c *Collector) Collect() []byte {
	m := ServerMetrics{
		Timestamp: time.Now().UnixMilli(),
		NumCPU:    runtime.NumCPU(),
		Hostname:  c.hostname,
		OS:        runtime.GOOS,
	}

	// CPU use since the previous call: exact over the whole interval, and no
	// 100ms sleep to take a sample.
	if cpuPct, err := cpu.Percent(0, false); err == nil && len(cpuPct) > 0 {
		m.CPUPercent = round2(cpuPct[0])
	}

	// Memory
	if v, err := mem.VirtualMemory(); err == nil {
		m.MemTotal = v.Total
		m.MemUsed = v.Used
		m.MemPercent = round2(v.UsedPercent)
	}

	// Disk (root partition)
	if d, err := disk.Usage("/"); err == nil {
		m.DiskTotal = d.Total
		m.DiskUsed = d.Used
		m.DiskPercent = round2(d.UsedPercent)
	}

	// Load averages (Linux/macOS only)
	if l, err := load.Avg(); err == nil {
		m.LoadAvg1 = round2(l.Load1)
		m.LoadAvg5 = round2(l.Load5)
		m.LoadAvg15 = round2(l.Load15)
	}

	// Uptime
	if u, err := host.Uptime(); err == nil {
		m.Uptime = u
	}

	// Top processes by CPU usage (top 10)
	if time.Since(c.topProcsAt) >= procInterval {
		c.topProcs = c.procs.top(10, m.MemTotal, time.Now())
		c.topProcsAt = time.Now()
	}
	m.TopProcs = c.topProcs

	data, err := json.Marshal(m)
	if err != nil {
		slog.Error("Failed to marshal metrics", "error", err)
		return nil
	}

	return data
}

func round2(v float64) float64 {
	return float64(int(v*100)) / 100
}
