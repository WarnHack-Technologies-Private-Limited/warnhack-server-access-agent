// Package metrics reports this machine's resource use to the gateway: CPU, memory, the system
// drive, uptime and the busiest processes.
//
// The JSON is the METRICS (0x08) payload server-agent sends, field for field, so the backend
// stores, charts and alerts on a Windows host exactly as it does a Linux one. Two differences
// are deliberate:
//
//   - There is no load average. Windows has no such counter, and a fabricated 0 would read as
//     "idle" on a busy machine. The load fields are omitted and the UI hides them.
//   - Process CPU is measured over the interval between two reports and expressed as a share of
//     the whole machine, the way Task Manager shows it, rather than as a lifetime average.
//
// The arithmetic lives here, free of system calls, so it is tested on any platform; the
// Windows calls that feed it are in source_windows.go.
package metrics

import (
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"sort"
	"sync"
	"time"
)

// TopProcesses is how many processes a report lists, matching server-agent.
const TopProcesses = 10

// primeDelay is how long the first report waits between its two samples. CPU use is a rate, so
// one sample alone says nothing; this only applies before there is a previous report.
const primeDelay = 250 * time.Millisecond

// Snapshot is the METRICS payload. Field names match server-agent's ServerMetrics and
// ServerMetrics in the web app.
type Snapshot struct {
	Timestamp   int64      `json:"ts"`
	CPUPercent  float64    `json:"cpu"`
	MemTotal    uint64     `json:"memTotal"`
	MemUsed     uint64     `json:"memUsed"`
	MemPercent  float64    `json:"memPct"`
	DiskTotal   uint64     `json:"diskTotal"`
	DiskUsed    uint64     `json:"diskUsed"`
	DiskPercent float64    `json:"diskPct"`
	Uptime      uint64     `json:"uptime"`
	NumCPU      int        `json:"numCpu"`
	Hostname    string     `json:"hostname"`
	OS          string     `json:"os"`
	ProcCount   int        `json:"procCount"`
	TopProcs    []ProcInfo `json:"procs"`
}

// ProcInfo is one process in the report.
type ProcInfo struct {
	PID  uint32  `json:"pid"`
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	User string  `json:"user"`
}

// cpuTimes are system-wide totals in 100 ns units, as GetSystemTimes reports them. Kernel time
// INCLUDES idle time; that is how Windows counts it, and cpuPercent relies on it.
type cpuTimes struct {
	Idle, Kernel, User uint64
}

// rawProc is one process as sampled.
type rawProc struct {
	PID  uint32
	Name string
	// Created distinguishes a process from a later one that reuses its PID.
	Created int64
	// CPU is kernel plus user time, in 100 ns units.
	CPU        uint64
	WorkingSet uint64
}

// rawSample is everything read from the system in one pass.
type rawSample struct {
	At        time.Time
	CPU       cpuTimes
	MemTotal  uint64
	MemAvail  uint64
	DiskTotal uint64
	DiskFree  uint64
	Uptime    time.Duration
	NumCPU    int
	Procs     []rawProc
}

// source reads the system. The Windows implementation makes the system calls; tests fake it.
type source interface {
	sample() (rawSample, error)
	// user names the account a process runs as, or "" when it cannot be read.
	user(pid uint32) string
}

// Collector produces reports. It keeps the previous sample, because every CPU figure is the
// difference between two.
type Collector struct {
	src      source
	log      *slog.Logger
	hostname string
	sleep    func(time.Duration)

	mu   sync.Mutex
	prev *rawSample
}

func newCollector(src source, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	h, _ := os.Hostname()
	return &Collector{src: src, log: log, hostname: h, sleep: time.Sleep}
}

// Collect returns one report as JSON, or nil when the system could not be read (the caller
// skips that tick).
func (c *Collector) Collect() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.prev == nil {
		first, err := c.src.sample()
		if err != nil {
			c.log.Warn("metrics sample failed", "error", err.Error())
			return nil
		}
		c.prev = &first
		c.sleep(primeDelay)
	}
	cur, err := c.src.sample()
	if err != nil {
		c.log.Warn("metrics sample failed", "error", err.Error())
		return nil
	}
	snap := build(*c.prev, cur, c.src.user)
	snap.Hostname = c.hostname
	c.prev = &cur

	data, err := json.Marshal(snap)
	if err != nil {
		c.log.Error("could not encode metrics", "error", err.Error())
		return nil
	}
	return data
}

// build turns two samples into a report. user is only asked about the processes that make the
// list, because looking up an account is far slower than reading CPU times.
func build(prev, cur rawSample, user func(pid uint32) string) Snapshot {
	s := Snapshot{
		Timestamp: cur.At.UnixMilli(),
		NumCPU:    cur.NumCPU,
		OS:        "windows",
		Uptime:    uint64(cur.Uptime / time.Second),
		ProcCount: len(cur.Procs),
	}
	s.CPUPercent = round2(cpuPercent(prev.CPU, cur.CPU))

	if cur.MemTotal > 0 && cur.MemAvail <= cur.MemTotal {
		s.MemTotal = cur.MemTotal
		s.MemUsed = cur.MemTotal - cur.MemAvail
		s.MemPercent = round2(pct(s.MemUsed, s.MemTotal))
	}
	if cur.DiskTotal > 0 && cur.DiskFree <= cur.DiskTotal {
		s.DiskTotal = cur.DiskTotal
		s.DiskUsed = cur.DiskTotal - cur.DiskFree
		s.DiskPercent = round2(pct(s.DiskUsed, s.DiskTotal))
	}

	s.TopProcs = topProcesses(prev, cur, TopProcesses)
	for i := range s.TopProcs {
		s.TopProcs[i].User = user(s.TopProcs[i].PID)
	}
	return s
}

// cpuPercent is the share of time the processors were busy between two samples.
func cpuPercent(prev, cur cpuTimes) float64 {
	// A counter that went backwards means the samples are not comparable (they never should be,
	// but a negative busy time must not reach a chart).
	if cur.Idle < prev.Idle || cur.Kernel < prev.Kernel || cur.User < prev.User {
		return 0
	}
	idle := cur.Idle - prev.Idle
	total := (cur.Kernel - prev.Kernel) + (cur.User - prev.User) // kernel already includes idle
	if total == 0 || idle > total {
		return 0
	}
	return clampPct(float64(total-idle) / float64(total) * 100)
}

// topProcesses ranks processes by CPU over the interval, then by memory, so an idle machine
// still lists what is holding its RAM rather than an arbitrary ten.
func topProcesses(prev, cur rawSample, limit int) []ProcInfo {
	type key struct {
		pid     uint32
		created int64
	}
	before := make(map[key]uint64, len(prev.Procs))
	for _, p := range prev.Procs {
		before[key{p.PID, p.Created}] = p.CPU
	}

	// Elapsed processor time across every core, in 100 ns units: the denominator that makes a
	// process using one core fully on a four-core machine read 25%, as in Task Manager.
	wall := cur.At.Sub(prev.At)
	capacity := float64(wall/100) * float64(max(cur.NumCPU, 1))

	out := make([]ProcInfo, 0, len(cur.Procs))
	for _, p := range cur.Procs {
		if p.PID == 0 {
			continue // the System Idle Process: its "CPU" is idle time
		}
		info := ProcInfo{PID: p.PID, Name: p.Name}
		// A process new since the last sample has no baseline; it reads 0 for one report rather
		// than charging it a lifetime of CPU as if it were spent in the last five seconds.
		if was, ok := before[key{p.PID, p.Created}]; ok && p.CPU >= was && capacity > 0 {
			info.CPU = round2(clampPct(float64(p.CPU-was) / capacity * 100))
		}
		if cur.MemTotal > 0 {
			info.Mem = round2(clampPct(pct(p.WorkingSet, cur.MemTotal)))
		}
		out = append(out, info)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CPU != out[j].CPU {
			return out[i].CPU > out[j].CPU
		}
		if out[i].Mem != out[j].Mem {
			return out[i].Mem > out[j].Mem
		}
		return out[i].PID < out[j].PID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole) * 100
}

func clampPct(v float64) float64 {
	switch {
	case math.IsNaN(v) || v < 0:
		return 0
	case v > 100:
		return 100
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
