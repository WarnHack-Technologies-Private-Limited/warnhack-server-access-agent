package metrics

import (
	"bytes"
	"cmp"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// clockTicks is USER_HZ, which Linux fixes at 100 on every architecture we build for.
const clockTicks = 100

// procSampler finds the busiest processes from /proc.
//
// gopsutil opened about five files per process on every call and reported each
// process's average CPU since it started, so a database that was busy last
// month outranked the one using a full core now. This reads one file per
// process, measures CPU since the previous sample, and looks up names and
// users only for the few processes it returns.
type procSampler struct {
	prev   map[procKey]uint64 // CPU ticks at the previous sample
	prevAt time.Time
	users  map[uint32]string
}

// procKey includes the start time because PIDs are reused.
type procKey struct {
	pid   int32
	start uint64
}

type procStat struct {
	name  string
	ticks uint64 // user + system
	start uint64 // ticks after boot
	rss   uint64 // bytes
}

func (s *procSampler) top(limit int, memTotal uint64, now time.Time) []ProcInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	uptime := readUptime()
	elapsed := now.Sub(s.prevAt).Seconds()
	current := make(map[procKey]uint64, len(s.prev))
	infos := make([]ProcInfo, 0, 64)

	for _, e := range entries {
		pid, err := strconv.ParseInt(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue // exited meanwhile
		}
		st, ok := parseStat(raw)
		if !ok {
			continue
		}
		key := procKey{int32(pid), st.start}
		current[key] = st.ticks

		var cpu float64
		if before, seen := s.prev[key]; seen && elapsed > 0 {
			cpu = float64(st.ticks-min(before, st.ticks)) / clockTicks / elapsed * 100
		} else if age := uptime - float64(st.start)/clockTicks; age > 0 {
			// First sight of this process: its average since it started.
			cpu = float64(st.ticks) / clockTicks / age * 100
		}
		var mem float64
		if memTotal > 0 {
			mem = float64(st.rss) / float64(memTotal) * 100
		}
		if cpu > 0 || mem > 0.1 {
			infos = append(infos, ProcInfo{PID: int32(pid), Name: st.name, CPU: round2(cpu), Mem: round2(mem)})
		}
	}
	s.prev, s.prevAt = current, now

	slices.SortFunc(infos, func(a, b ProcInfo) int {
		return cmp.Or(cmp.Compare(b.CPU, a.CPU), cmp.Compare(b.Mem, a.Mem), cmp.Compare(a.PID, b.PID))
	})
	infos = infos[:min(limit, len(infos))]
	for i := range infos {
		s.describe(&infos[i])
	}
	return infos
}

// describe fills in the owner, and the full name where the kernel cut it to 15 bytes.
func (s *procSampler) describe(p *ProcInfo) {
	dir := "/proc/" + strconv.Itoa(int(p.PID))
	if info, err := os.Stat(dir); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			p.User = s.username(st.Uid)
		}
	}
	if len(p.Name) == 15 {
		if raw, err := os.ReadFile(dir + "/cmdline"); err == nil {
			arg0, _, _ := bytes.Cut(raw, []byte{0})
			if full := filepath.Base(string(arg0)); len(full) > 15 && full[:15] == p.Name {
				p.Name = full
			}
		}
	}
}

func (s *procSampler) username(uid uint32) string {
	if name, ok := s.users[uid]; ok {
		return name
	}
	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	if s.users == nil {
		s.users = make(map[uint32]string)
	}
	s.users[uid] = name
	return name
}

// parseStat reads the fields of /proc/<pid>/stat. The name is in parentheses
// and may itself contain spaces and parentheses, so fields count from the last one.
func parseStat(raw []byte) (procStat, bool) {
	open, end := bytes.IndexByte(raw, '('), bytes.LastIndexByte(raw, ')')
	if open < 0 || end < open {
		return procStat{}, false
	}
	f := bytes.Fields(raw[end+1:]) // f[0] is field 3, the state
	if len(f) < 22 {
		return procStat{}, false
	}
	num := func(field int) uint64 {
		n, _ := strconv.ParseUint(string(f[field-3]), 10, 64)
		return n
	}
	return procStat{
		name:  string(raw[open+1 : end]),
		ticks: num(14) + num(15),
		start: num(22),
		rss:   num(24) * uint64(os.Getpagesize()),
	}, true
}

func readUptime() float64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	first, _, _ := bytes.Cut(raw, []byte{' '})
	v, _ := strconv.ParseFloat(string(first), 64)
	return v
}
