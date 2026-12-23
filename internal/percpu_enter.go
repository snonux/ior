package internal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"git.buetow.org/ior/internal/probemanager"

	"golang.org/x/sys/unix"
)

// Workaround for kernels that run the BPF programs of some sys_enter
// tracepoints on CPU 0 only.
//
// Since Linux 6.19 perf_syscall_enter (kernel/trace/trace_syscalls.c) copies
// the user memory a syscall's pointer argument refers to (pathnames, write's
// buffer, ...) into the event. A stable backport, "tracing: perf: Fix stale
// head for perf syscall tracing", added a check behind that copy which leaves
// the function when the current CPU has no perf event on the tracepoint - and
// it stands before the BPF programs run. libbpf attaches a classic tracepoint
// program through one perf event, opened on CPU 0, so on every other CPU the
// enter handler of openat, write, mkdir, ... is silently not run: no ring
// buffer drop, no recursion miss, only an exit without an enter. Mainline is
// fine, because it runs the programs earlier; Linux 7.1.6 and Ubuntu's 7.0
// kernels (7.0.0-38-generic, 7.0.0-1020-azure) have the defect, and a later
// Ubuntu 7.0 (7.0.0-1027-azure) reverted the backport. Report and revert:
// https://patchew.org/linux/20260816133101.83109-1-admin@ptr1337.dev/
//
// The remedy is to give every other CPU a perf event of its own on the
// tracepoint ("companion"), which makes the check pass. A companion carries
// no program: a tracepoint's programs hang on the tracepoint, not on the perf
// event, so a second program link would run the handler twice. It costs
// little, because ior's handlers return 0 and the kernel then leaves before
// it hands the record to any perf event.
//
// Companions take one fd per affected tracepoint and CPU, so they are opened
// only on the tracepoints that copy user memory (tracepointCopiesUser) and only
// before Linux 7.2, the first release that runs the programs early enough.
// That includes kernels without the backport, where companions change nothing.
// Trying a program out on another CPU would tell the kernels apart, but not
// reliably: a second ior, or perf, tracing the same tracepoint hides the
// defect for as long as it runs, and it would come back when that one ends.
// A CPU brought online later in the session is not covered.

// enterProgPrefix starts the name of every generated sys_enter handler.
const enterProgPrefix = "handle_sys_enter_"

// enterProgramsRunEverywhereSince is the first kernel that runs the BPF
// programs of a sys_enter tracepoint before it looks for perf events.
var enterProgramsRunEverywhereSince = [2]int{7, 2}

// tracefsRoots are the places the tracepoint directory can be mounted at.
var tracefsRoots = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// onlineCPUsPath lists the CPUs that are online, such as "0-3,8".
const onlineCPUsPath = "/sys/devices/system/cpu/online"

// perCPUEnterAttacher is an Attacher whose sys_enter programs get companion
// perf events with their link. Every other program is handed out as it is.
type perCPUEnterAttacher struct {
	probemanager.Attacher
	// companions opens the companion events of a tracepoint. It may return
	// some together with an error.
	companions func(tracepoint string) ([]int, error)
	warn       func(args ...any)
}

// GetProgram implements probemanager.Attacher.
func (a perCPUEnterAttacher) GetProgram(name string) (probemanager.Program, error) {
	prog, err := a.Attacher.GetProgram(name)
	if err != nil || !strings.HasPrefix(name, enterProgPrefix) {
		return prog, err
	}
	return perCPUEnterProgram{Program: prog, attacher: a}, nil
}

type perCPUEnterProgram struct {
	probemanager.Program
	attacher perCPUEnterAttacher
}

// AttachTracepoint attaches the program and opens the companions. Failing to
// open them is a warning, not an error: CPU 0 is still traced.
func (p perCPUEnterProgram) AttachTracepoint(category, name string) (probemanager.Link, error) {
	link, err := p.Program.AttachTracepoint(category, name)
	if err != nil {
		return nil, err
	}
	fds, err := p.attacher.companions(name)
	if err != nil {
		p.attacher.warn(fmt.Sprintf("ior: cannot open a perf event of %s on every CPU, "+
			"some kernels then miss its calls on CPUs other than 0: %v", name, err))
	}
	if len(fds) == 0 {
		return link, nil
	}
	return &companionLink{Link: link, fds: fds}, nil
}

// companionLink is a link with companion events, which go when it goes. Like
// every probemanager.Link it is destroyed once.
type companionLink struct {
	probemanager.Link
	fds []int
}

// Destroy detaches the program first, so that it is never attached without
// its companions.
func (l *companionLink) Destroy() error {
	err := l.Link.Destroy()
	closeFDs(l.fds)
	l.fds = nil
	return err
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd) // nothing to flush, and the fd is gone either way
	}
}

// withPerCPUEnterEvents returns attacher, wrapped in a perCPUEnterAttacher
// unless the kernel release is known to be without the defect. A kernel that
// copies no user memory gets the wrapper too, but no companions.
func withPerCPUEnterEvents(attacher probemanager.Attacher, release string, warn func(args ...any)) probemanager.Attacher {
	if kernelAtLeast(release, enterProgramsRunEverywhereSince) {
		return attacher
	}
	return perCPUEnterAttacher{Attacher: attacher, companions: openCompanions, warn: warn}
}

// openCompanions opens a perf event on tracepoint for each online CPU but
// CPU 0, which has libbpf's. It opens none on a tracepoint that copies no user
// memory. On an error it returns the events it did open as well.
func openCompanions(tracepoint string) ([]int, error) {
	copies, err := tracepointCopiesUser(tracepoint)
	if err != nil || !copies {
		return nil, err
	}
	cpus, err := onlineCPUs()
	if err != nil {
		return nil, err
	}
	id, err := tracepointID(tracepoint)
	if err != nil {
		return nil, err
	}
	var fds []int
	var errs []error
	for _, cpu := range cpus {
		if cpu == 0 {
			continue
		}
		fd, err := openTracepointEvent(id, cpu)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		fds = append(fds, fd)
	}
	return fds, errors.Join(errs...)
}

// openTracepointEvent opens a counting perf event on the tracepoint id for
// all tasks on cpu.
func openTracepointEvent(id uint64, cpu int) (int, error) {
	attr := unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_TRACEPOINT,
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config: id,
	}
	fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("open perf event of tracepoint %d on CPU %d: %w", id, cpu, err)
	}
	return fd, nil
}

// readTracepointFile reads a file of the directory of a syscall tracepoint.
func readTracepointFile(tracepoint, file string) (string, error) {
	var firstErr error
	for _, root := range tracefsRoots {
		data, err := os.ReadFile(filepath.Join(root, "events", "syscalls", tracepoint, file))
		if err == nil {
			return string(data), nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", firstErr
}

// tracepointCopiesUser reports whether the kernel copies user memory into the
// events of a sys_enter tracepoint. Such an event has a dynamic field for it,
// such as "__data_loc char[] __filename_val"; the arguments are all plain.
func tracepointCopiesUser(tracepoint string) (bool, error) {
	format, err := readTracepointFile(tracepoint, "format")
	if err != nil {
		return false, err
	}
	return strings.Contains(format, "field:__data_loc "), nil
}

func tracepointID(tracepoint string) (uint64, error) {
	text, err := readTracepointFile(tracepoint, "id")
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(text), 10, 64)
}

func onlineCPUs() ([]int, error) {
	data, err := os.ReadFile(onlineCPUsPath)
	if err != nil {
		return nil, err
	}
	return parseCPUList(string(data))
}

// parseCPUList parses the kernel's CPU list format, such as "0-3,8".
func parseCPUList(list string) ([]int, error) {
	var cpus []int
	for part := range strings.SplitSeq(strings.TrimSpace(list), ",") {
		from, to, isRange := strings.Cut(part, "-")
		first, err := strconv.Atoi(from)
		if err != nil {
			return nil, fmt.Errorf("CPU list %q: %w", list, err)
		}
		last := first
		if isRange {
			if last, err = strconv.Atoi(to); err != nil {
				return nil, fmt.Errorf("CPU list %q: %w", list, err)
			}
		}
		for cpu := first; cpu <= last; cpu++ {
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}
