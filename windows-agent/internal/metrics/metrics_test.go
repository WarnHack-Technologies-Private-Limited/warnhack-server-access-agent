package metrics

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"
)

var t0 = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

// fakeSource returns queued samples in order.
type fakeSource struct {
	samples []rawSample
	err     error
	users   map[uint32]string
	asked   []uint32
}

func (f *fakeSource) sample() (rawSample, error) {
	if f.err != nil {
		return rawSample{}, f.err
	}
	if len(f.samples) == 0 {
		return rawSample{}, errors.New("no more samples")
	}
	s := f.samples[0]
	f.samples = f.samples[1:]
	return s, nil
}

func (f *fakeSource) user(pid uint32) string {
	f.asked = append(f.asked, pid)
	return f.users[pid]
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testCollector(src source) *Collector {
	c := newCollector(src, quiet())
	c.hostname = "DESKTOP-TEST"
	c.sleep = func(time.Duration) {}
	return c
}

func TestCPUPercentCountsIdleInsideKernelTime(t *testing.T) {
	// 1000 units elapsed per core-sum: kernel 600 (of which idle 500), user 400.
	// Busy = 1000 - 500 = 500 → 50%.
	got := cpuPercent(cpuTimes{}, cpuTimes{Idle: 500, Kernel: 600, User: 400})
	if got != 50 {
		t.Errorf("cpuPercent = %v, want 50", got)
	}
}

func TestCPUPercentGuardsAgainstUnusableSamples(t *testing.T) {
	cases := map[string][2]cpuTimes{
		"no time passed":     {{Idle: 5, Kernel: 10, User: 1}, {Idle: 5, Kernel: 10, User: 1}},
		"counter went back":  {{Idle: 50, Kernel: 100, User: 10}, {Idle: 40, Kernel: 120, User: 20}},
		"idle exceeds total": {{}, {Idle: 500, Kernel: 100, User: 100}},
	}
	for name, c := range cases {
		if got := cpuPercent(c[0], c[1]); got != 0 {
			t.Errorf("%s: cpuPercent = %v, want 0", name, got)
		}
	}
}

func TestProcessCPUIsAShareOfTheWholeMachine(t *testing.T) {
	// Four cores, five seconds: a process that used one full core for those five seconds
	// (5 s = 50,000,000 units of 100 ns) is 25% of the machine, as Task Manager shows it.
	prev := rawSample{At: t0, NumCPU: 4, MemTotal: 1000, Procs: []rawProc{
		{PID: 10, Name: "busy.exe", Created: 1, CPU: 0},
	}}
	cur := rawSample{At: t0.Add(5 * time.Second), NumCPU: 4, MemTotal: 1000, Procs: []rawProc{
		{PID: 10, Name: "busy.exe", Created: 1, CPU: 50_000_000, WorkingSet: 100},
	}}
	got := topProcesses(prev, cur, 10)
	if len(got) != 1 || got[0].CPU != 25 || got[0].Mem != 10 {
		t.Fatalf("got %+v, want busy.exe at 25%% CPU and 10%% memory", got)
	}
}

func TestANewOrReusedPIDHasNoCPUUntilItHasABaseline(t *testing.T) {
	prev := rawSample{At: t0, NumCPU: 1, Procs: []rawProc{
		{PID: 20, Name: "old.exe", Created: 1, CPU: 0},
	}}
	cur := rawSample{At: t0.Add(time.Second), NumCPU: 1, Procs: []rawProc{
		// Same PID, different creation time: a different process with a lifetime of CPU.
		{PID: 20, Name: "new.exe", Created: 2, CPU: 9_000_000},
		{PID: 21, Name: "fresh.exe", Created: 3, CPU: 9_000_000},
	}}
	for _, p := range topProcesses(prev, cur, 10) {
		if p.CPU != 0 {
			t.Errorf("%s reads %v%% CPU with no baseline, want 0", p.Name, p.CPU)
		}
	}
}

func TestTopProcessesRanksByCPUThenMemoryAndSkipsIdle(t *testing.T) {
	prev := rawSample{At: t0, NumCPU: 1, MemTotal: 1000, Procs: []rawProc{
		{PID: 0, Name: "[System Process]"},
		{PID: 1, Created: 1}, {PID: 2, Created: 1}, {PID: 3, Created: 1},
	}}
	cur := rawSample{At: t0.Add(time.Second), NumCPU: 1, MemTotal: 1000, Procs: []rawProc{
		{PID: 0, Name: "[System Process]", CPU: 9_000_000},
		{PID: 1, Name: "small.exe", Created: 1, WorkingSet: 10},
		{PID: 2, Name: "big.exe", Created: 1, WorkingSet: 500},
		{PID: 3, Name: "cpu.exe", Created: 1, CPU: 1_000_000, WorkingSet: 1},
	}}
	got := topProcesses(prev, cur, 2)
	if len(got) != 2 || got[0].Name != "cpu.exe" || got[1].Name != "big.exe" {
		t.Errorf("got %+v, want cpu.exe then big.exe (idle excluded, limit 2)", got)
	}
}

func TestFirstReportPrimesThenMeasures(t *testing.T) {
	src := &fakeSource{
		users: map[uint32]string{7: "admin"},
		samples: []rawSample{
			{At: t0, NumCPU: 2, CPU: cpuTimes{Idle: 100, Kernel: 200, User: 100},
				Procs: []rawProc{{PID: 7, Name: "a.exe", Created: 1}}},
			{At: t0.Add(250 * time.Millisecond), NumCPU: 2, CPU: cpuTimes{Idle: 175, Kernel: 300, User: 200},
				MemTotal: 8 << 30, MemAvail: 2 << 30, DiskTotal: 100 << 30, DiskFree: 25 << 30,
				Uptime: 90 * time.Minute,
				Procs:  []rawProc{{PID: 7, Name: "a.exe", Created: 1}, {PID: 8, Name: "b.exe", Created: 1}}},
		},
	}
	c := testCollector(src)
	raw := c.Collect()
	if raw == nil {
		t.Fatal("Collect returned nil")
	}

	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	// Delta: idle 75, kernel 100, user 100 → total 200, busy 125 → 62.5%.
	if s.CPUPercent != 62.5 {
		t.Errorf("cpu = %v, want 62.5", s.CPUPercent)
	}
	if s.MemPercent != 75 || s.MemUsed != 6<<30 || s.DiskPercent != 75 {
		t.Errorf("mem %v%% (%d used), disk %v%%; want 75, 6 GiB, 75", s.MemPercent, s.MemUsed, s.DiskPercent)
	}
	if s.Uptime != 5400 || s.NumCPU != 2 || s.OS != "windows" || s.Hostname != "DESKTOP-TEST" || s.ProcCount != 2 {
		t.Errorf("unexpected header fields: %+v", s)
	}
	if len(s.TopProcs) != 2 {
		t.Fatalf("procs = %+v", s.TopProcs)
	}
	for _, p := range s.TopProcs {
		if p.PID == 7 && p.User != "admin" {
			t.Errorf("user for pid 7 = %q, want admin", p.User)
		}
	}
}

func TestOnlyListedProcessesAreLookedUp(t *testing.T) {
	var procs []rawProc
	for i := 1; i <= 50; i++ {
		procs = append(procs, rawProc{PID: uint32(i), Created: 1})
	}
	src := &fakeSource{samples: []rawSample{
		{At: t0, NumCPU: 1, Procs: procs},
		{At: t0.Add(time.Second), NumCPU: 1, Procs: procs},
	}}
	testCollector(src).Collect()
	if len(src.asked) != TopProcesses {
		t.Errorf("looked up %d accounts, want %d (only the listed processes)", len(src.asked), TopProcesses)
	}
}

func TestLaterReportsMeasureAgainstThePreviousReport(t *testing.T) {
	src := &fakeSource{samples: []rawSample{
		{At: t0, CPU: cpuTimes{}},
		{At: t0.Add(time.Second), CPU: cpuTimes{Idle: 100, Kernel: 100, User: 0}},      // idle
		{At: t0.Add(6 * time.Second), CPU: cpuTimes{Idle: 100, Kernel: 150, User: 50}}, // fully busy
	}}
	c := testCollector(src)
	c.Collect()
	var s Snapshot
	if err := json.Unmarshal(c.Collect(), &s); err != nil {
		t.Fatal(err)
	}
	if s.CPUPercent != 100 {
		t.Errorf("second report cpu = %v, want 100 (measured from the first report, not re-primed)", s.CPUPercent)
	}
}

func TestAFailedSampleSkipsTheTick(t *testing.T) {
	c := testCollector(&fakeSource{err: fmt.Errorf("boom")})
	if got := c.Collect(); got != nil {
		t.Errorf("Collect = %s, want nil", got)
	}
}

// The payload is read by the WarnHack backend as shared ServerMetrics. A renamed
// field would not fail anywhere — the Monitor page would just show a blank — so pin the names.
func TestPayloadFieldNamesMatchTheBackend(t *testing.T) {
	raw, err := json.Marshal(Snapshot{TopProcs: []ProcInfo{{}}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ts", "cpu", "memTotal", "memUsed", "memPct", "diskTotal", "diskUsed",
		"diskPct", "uptime", "numCpu", "hostname", "os", "procCount", "procs"} {
		if _, ok := m[k]; !ok {
			t.Errorf("payload is missing %q", k)
		}
	}
	for _, k := range []string{"load1", "load5", "load15"} {
		if _, ok := m[k]; ok {
			t.Errorf("payload carries %q; Windows has no load average and must not report a fake one", k)
		}
	}
	proc := m["procs"].([]any)[0].(map[string]any)
	for _, k := range []string{"pid", "name", "cpu", "mem", "user"} {
		if _, ok := proc[k]; !ok {
			t.Errorf("process entry is missing %q", k)
		}
	}
}
