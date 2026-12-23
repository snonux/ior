package internal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
// only where the running kernel shows the defect (cpu0OnlyEnterPrograms asks
// it, instead of guessing from a version that says nothing about backports),
// and only on the tracepoints that copy user memory (tracepointCopiesUser).
// A CPU brought online later in the session is not covered.

// enterProgPrefix starts the name of every generated sys_enter handler.
const enterProgPrefix = "handle_sys_enter_"

// probeTracepoint is the tracepoint cpu0OnlyEnterPrograms tests the kernel
// with. fsopen(NULL, 0) always fails without any effect, takes the copying
// path, and hardly anything else on a host calls it.
const probeTracepoint = "sys_enter_fsopen"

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
		p.attacher.warn(fmt.Sprintf("ior: this kernel runs the %s probe on CPU 0 only and the workaround "+
			"failed, calls on other CPUs may be missing: %v", name, err))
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
// when the running kernel needs it.
func withPerCPUEnterEvents(attacher probemanager.Attacher, log bpfSetupLog) probemanager.Attacher {
	copies, err := tracepointCopiesUser(probeTracepoint)
	if err != nil || !copies {
		// A kernel without the copy is without the defect. An unreadable
		// tracefs fails every attach, which is reported there.
		return attacher
	}
	cpus, err := onlineCPUs()
	if err != nil {
		log.warn(fmt.Sprintf("ior: cannot tell whether this kernel runs syscall probes on every CPU: %v", err))
		return attacher
	}
	if len(cpus) < 2 {
		return attacher
	}
	affected, err := cpu0OnlyEnterPrograms()
	if err != nil {
		// Companions do no harm on a sound kernel, missing calls do.
		log.status(fmt.Sprintf("ior: cannot test whether this kernel runs syscall probes on CPU 0 only, "+
			"assuming it does: %v", err))
		affected = true
	}
	if !affected {
		return attacher
	}
	return perCPUEnterAttacher{
		Attacher:   attacher,
		companions: func(tracepoint string) ([]int, error) { return openCompanions(tracepoint, cpus) },
		warn:       log.warn,
	}
}

// openCompanions opens a perf event on tracepoint for each of cpus but CPU 0,
// which has libbpf's. It opens none on a tracepoint that copies no user
// memory. On an error it returns the events it did open as well.
func openCompanions(tracepoint string, cpus []int) ([]int, error) {
	copies, err := tracepointCopiesUser(tracepoint)
	if err != nil || !copies {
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

// cpu0OnlyEnterPrograms asks the running kernel whether it has the defect: it
// attaches a program that does nothing to probeTracepoint the way libbpf
// does, makes the syscall on another CPU, and looks whether the program ran.
func cpu0OnlyEnterPrograms() (bool, error) {
	id, err := tracepointID(probeTracepoint)
	if err != nil {
		return false, err
	}
	stats, err := enableBPFRunStats()
	if err != nil {
		return false, err
	}
	defer closeFDs([]int{stats})
	prog, err := loadNoopTracepointProgram()
	if err != nil {
		return false, err
	}
	defer closeFDs([]int{prog})
	event, err := openTracepointEvent(id, 0)
	if err != nil {
		return false, err
	}
	defer closeFDs([]int{event})
	if err := unix.IoctlSetInt(event, unix.PERF_EVENT_IOC_SET_BPF, prog); err != nil {
		return false, fmt.Errorf("attach the test program: %w", err)
	}
	if err := callProbeSyscallOffCPU0(); err != nil {
		return false, err
	}
	runs, err := bpfProgRunCount(prog)
	return runs == 0, err
}

// callProbeSyscallOffCPU0 makes the syscall of probeTracepoint on a CPU other
// than 0. It does so on a thread of its own, which it never unlocks: the
// runtime ends that thread with the goroutine, and its CPU affinity with it.
func callProbeSyscallOffCPU0() error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- func() error {
			var allowed, target unix.CPUSet
			if err := unix.SchedGetaffinity(0, &allowed); err != nil {
				return fmt.Errorf("read CPU affinity: %w", err)
			}
			allowed.Clear(0)
			for cpu := 1; allowed.Count() > 0 && target.Count() == 0; cpu++ {
				if allowed.IsSet(cpu) {
					target.Set(cpu)
				}
			}
			if target.Count() == 0 {
				return errors.New("ior may run on CPU 0 only")
			}
			if err := unix.SchedSetaffinity(0, &target); err != nil {
				return fmt.Errorf("set CPU affinity: %w", err)
			}
			// It fails (EFAULT); only that it was entered matters.
			_, _, _ = unix.Syscall(unix.SYS_FSOPEN, 0, 0, 0)
			return nil
		}()
	}()
	return <-done
}

// bpfEnableStatsAttr is the bpf_attr of BPF_ENABLE_STATS.
type bpfEnableStatsAttr struct{ kind uint32 }

// enableBPFRunStats makes the kernel count the runs of every program until
// the returned descriptor is closed; it does not do so by itself.
func enableBPFRunStats() (int, error) {
	attr := &bpfEnableStatsAttr{kind: unix.BPF_STATS_RUN_TIME}
	fd, err := bpfCall(unix.BPF_ENABLE_STATS, unsafe.Pointer(attr), unsafe.Sizeof(*attr))
	if err != nil {
		return -1, fmt.Errorf("enable BPF run statistics: %w", err)
	}
	return fd, nil
}

// bpfProgLoadAttr is the leading part of the bpf_attr of BPF_PROG_LOAD; the
// kernel takes what is not passed as zero. As in bpfObjInfoAttr the kernel's
// __aligned_u64 addresses are pointers here.
type bpfProgLoadAttr struct {
	progType uint32
	insnCnt  uint32
	insns    unsafe.Pointer
	license  unsafe.Pointer
}

// loadNoopTracepointProgram loads "return 0" as a tracepoint program.
func loadNoopTracepointProgram() (int, error) {
	insns := [2]uint64{
		noopInsn(unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K), // r0 = 0
		noopInsn(unix.BPF_JMP | unix.BPF_EXIT),
	}
	license := [4]byte{'G', 'P', 'L'}
	attr := &bpfProgLoadAttr{
		progType: unix.BPF_PROG_TYPE_TRACEPOINT,
		insnCnt:  uint32(len(insns)),
		insns:    unsafe.Pointer(&insns[0]),
		license:  unsafe.Pointer(&license[0]),
	}
	fd, err := bpfCall(unix.BPF_PROG_LOAD, unsafe.Pointer(attr), unsafe.Sizeof(*attr))
	if err != nil {
		return -1, fmt.Errorf("load the test program: %w", err)
	}
	return fd, nil
}

// noopInsn is the struct bpf_insn with opcode and nothing else set: the
// opcode is its first byte.
func noopInsn(opcode byte) uint64 {
	return binary.NativeEndian.Uint64([]byte{opcode, 0, 0, 0, 0, 0, 0, 0})
}

// bpfProgInfoRunCntOffset is where run_cnt lies in struct bpf_prog_info, the
// __u64 before recursion_misses (bpfProgInfoMissesOffset).
const bpfProgInfoRunCntOffset = bpfProgInfoMissesOffset - 8

// bpfProgRunCount reads how often the program behind fd ran while run
// statistics were enabled.
func bpfProgRunCount(fd int) (uint64, error) {
	reader := newProgMissesReader()
	if _, _, err := reader.misses(fd); err != nil {
		return 0, err
	}
	if reader.attr.infoLen < bpfProgInfoRunCntOffset+8 {
		return 0, errors.New("the kernel does not report program runs")
	}
	return binary.NativeEndian.Uint64(reader.info[bpfProgInfoRunCntOffset:]), nil
}

// bpfCall is bpf(2) for a command that returns a descriptor.
func bpfCall(cmd uintptr, attr unsafe.Pointer, size uintptr) (int, error) {
	fd, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(attr), size)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}
