package metrics

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestParseStat(t *testing.T) {
	raw := []byte("42 (a) b (c) S 1 42 42 0 -1 4194560 1 2 3 4 150 50 0 0 20 0 1 0 9000 1000000 25 18446744073709551615")
	st, ok := parseStat(raw)
	if !ok || st.name != "a) b (c" || st.ticks != 200 || st.start != 9000 || st.rss != 25*uint64(os.Getpagesize()) {
		t.Fatalf("got %+v ok=%v", st, ok)
	}
	for _, bad := range []string{"", "42 (x", "42 (x) S 1"} {
		if _, ok := parseStat([]byte(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTopReportsCurrentCPU(t *testing.T) {
	busy := exec.Command("sh", "-c", "while :; do :; done")
	if err := busy.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = busy.Process.Kill(); _ = busy.Wait() }()

	find := func(l []ProcInfo) *ProcInfo {
		for i := range l {
			if int(l[i].PID) == busy.Process.Pid {
				return &l[i]
			}
		}
		return nil
	}
	var s procSampler
	s.top(1000, 1<<34, time.Now())
	time.Sleep(700 * time.Millisecond)
	p := find(s.top(1000, 1<<34, time.Now()))
	if p == nil || p.CPU < 15 || p.CPU > 115 || p.Name != "sh" || p.User == "" {
		t.Fatalf("busy process reported as %+v", p)
	}

	_ = busy.Process.Signal(os.Signal(sigStop))
	time.Sleep(50 * time.Millisecond)
	s.top(1000, 1<<34, time.Now())
	time.Sleep(500 * time.Millisecond)
	if p := find(s.top(1000, 1<<34, time.Now())); p != nil && p.CPU > 5 {
		t.Fatalf("stopped process still reported at %.1f%%", p.CPU)
	}
}

func BenchmarkTop(b *testing.B) {
	var s procSampler
	for i := 0; i < b.N; i++ {
		s.top(10, 1<<34, time.Now())
	}
}
