//go:build windows

package metrics

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procK32GetProcessMemInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
)

// memoryStatusEx is MEMORYSTATUSEX.
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// processMemoryCounters is PROCESS_MEMORY_COUNTERS.
type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// NewCollector builds the Windows collector. The agent runs as SYSTEM, so it can read every
// process except the few protected ones, which simply report no CPU or memory.
func NewCollector(log *slog.Logger) *Collector {
	return newCollector(&winSource{disk: systemDrive(), users: map[string]string{}}, log)
}

type winSource struct {
	disk string

	// users caches SID → account name. LookupAccountSid can go to a domain controller, so it
	// must not run for every process every five seconds.
	mu    sync.Mutex
	users map[string]string
}

// systemDrive is the volume Windows is installed on — the counterpart of "/" on Linux.
func systemDrive() string {
	if dir, err := windows.GetSystemWindowsDirectory(); err == nil {
		if vol := filepath.VolumeName(dir); vol != "" {
			return vol + `\`
		}
	}
	return `C:\`
}

func (w *winSource) sample() (rawSample, error) {
	s := rawSample{
		At:     time.Now(),
		Uptime: windows.DurationSinceBoot(),
		NumCPU: int(windows.GetActiveProcessorCount(windows.ALL_PROCESSOR_GROUPS)),
	}

	var idle, kernel, user windows.Filetime
	if r, _, err := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)),
	); r == 0 {
		return s, fmt.Errorf("GetSystemTimes: %w", err)
	}
	s.CPU = cpuTimes{Idle: ft(idle), Kernel: ft(kernel), User: ft(user)}

	mem := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem))); r != 0 {
		s.MemTotal, s.MemAvail = mem.TotalPhys, mem.AvailPhys
	}

	if p, err := windows.UTF16PtrFromString(w.disk); err == nil {
		var avail, total, free uint64
		if windows.GetDiskFreeSpaceEx(p, &avail, &total, &free) == nil {
			s.DiskTotal, s.DiskFree = total, free
		}
	}

	procs, err := processes()
	if err != nil {
		// CPU and memory are still worth reporting without the process list.
		return s, nil
	}
	s.Procs = procs
	return s, nil
}

// processes lists every process with its CPU time and working set.
func processes() ([]rawProc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var out []rawProc
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		p := rawProc{PID: entry.ProcessID, Name: windows.UTF16ToString(entry.ExeFile[:])}
		if p.PID != 0 {
			readProcess(&p)
		}
		out = append(out, p)
	}
	return out, nil
}

// readProcess fills in CPU time and working set. A process that exited or refuses access keeps
// zeros: it still counts, it just cannot rank.
func readProcess(p *rawProc) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)

	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		p.Created = int64(ft(created))
		p.CPU = ft(kernel) + ft(user)
	}
	pmc := processMemoryCounters{CB: uint32(unsafe.Sizeof(processMemoryCounters{}))}
	if r, _, _ := procK32GetProcessMemInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB)); r != 0 {
		p.WorkingSet = uint64(pmc.WorkingSetSize)
	}
}

func (w *winSource) user(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	sid := tu.User.Sid.String()

	w.mu.Lock()
	defer w.mu.Unlock()
	if name, ok := w.users[sid]; ok {
		return name
	}
	name, _, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		name = sid // an orphaned or unreachable domain SID: show it rather than nothing
	}
	w.users[sid] = name
	return name
}

// ft reads a FILETIME as a count of 100 ns units.
func ft(t windows.Filetime) uint64 {
	return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime)
}
