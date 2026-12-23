package internal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"git.buetow.org/ior/internal/flags"
	"git.buetow.org/ior/internal/probemanager"

	bpf "github.com/aquasecurity/libbpfgo"
	"golang.org/x/sys/unix"
)

// These tests need root: they load the real BPF object, attach a classic
// tracepoint (sched_process_exec) and the raw tracepoint (task_rename), make
// libbpf's destroy of both links fail, and close the module. They skip for
// any other user, so `mage test` passes them by; `mage integrationTest` runs
// them as root (runRootLinkTests in Magefile.go, with the names listed in
// gatecmd.RootLinkTests: internal/buildgate fails when a test here is added
// or renamed without it, and the step itself fails unless each of them is
// reported as passed - a skip is not a pass).
//
// The failure is real, not faked: the test closes the link's fds behind
// libbpf's back, so the PERF_EVENT_IOC_DISABLE ioctl of the classic link and
// the close(2) of the raw link fail with EBADF, which libbpfgo's Destroy
// returns (see libbpfLink for the sources).
//
// Each scenario runs in a child process, the test binary re-executed as
// TestLibbpfLinkHelperProcess, for two reasons. What is tested is a use after
// free in C: when it happens the process dies in bpf_link__destroy, and no Go
// test can report anything after that. And closing an fd that libbpf still
// believes it owns is only safe where nothing else opens files in between -
// libbpf closes the number again, whoever has it by then - which holds for a
// child that does nothing else, not for a test binary.
//
// The last two tests here are of another kind and run in the test binary
// itself, because no test without a kernel can do what they do: one reads the
// skipped runs (recursion_misses, task 723) of really attached programs
// through the same seam, the other shows that a sys_enter program runs on CPUs
// other than 0 (percpu_enter.go).

const (
	linkHelperEnv      = "IOR_TEST_LIBBPF_LINK_HELPER"
	linkHelperSurvived = "SURVIVED-MODULE-CLOSE"
	// linkHelperNoFDLeft is the helper's report that Module.Close released
	// every fd of the module: nothing was left open to avoid the crash.
	linkHelperNoFDLeft = "bpf fds left=0"
	// The scenarios: who hands out the links (ior's seam, or libbpfgo
	// directly) and whether their destroy is made to fail.
	linkScenarioWrappedFailed = "wrapped-failed"
	linkScenarioWrappedClean  = "wrapped-clean"
	linkScenarioBareFailed    = "bare-failed"
)

// The fix: a failed Destroy of a link ior handed out leaves no pointer for
// Module.Close to destroy again, the error still reaches the caller, and the
// module closes completely - no program, map or link fd stays open.
func TestModuleCloseSurvivesAFailedDestroyOfIorsLinks(t *testing.T) {
	out, err := runLinkHelper(t, linkScenarioWrappedFailed)
	if err != nil {
		t.Fatalf("helper died (%v), output:\n%s", err, out)
	}
	requireLinkHelperLines(t, out,
		"classic destroy=EBADF pointer=cleared",
		"raw destroy=EBADF pointer=cleared",
		linkHelperSurvived, linkHelperNoFDLeft)
}

// The negative: without a failure Destroy returns nil, libbpfgo clears its
// pointer itself, and the module closes as it always did.
func TestModuleCloseAfterACleanDestroyOfIorsLinks(t *testing.T) {
	out, err := runLinkHelper(t, linkScenarioWrappedClean)
	if err != nil {
		t.Fatalf("helper died (%v), output:\n%s", err, out)
	}
	requireLinkHelperLines(t, out,
		"classic destroy=nil pointer=cleared",
		"raw destroy=nil pointer=cleared",
		linkHelperSurvived, linkHelperNoFDLeft)
}

// The defect libbpfLink works around, on a link taken from libbpfgo directly:
// after a failed Destroy its pointer is still set. That part is deterministic
// and fails once libbpfgo clears the pointer before it returns the errno -
// libbpfLink's zeroing is then redundant and can go. What Module.Close does
// with the kept pointer is a use after free, which usually kills the child
// but is not bound to; either outcome is only logged.
func TestBareLibbpfgoLinkKeepsItsPointerAfterAFailedDestroy(t *testing.T) {
	out, err := runLinkHelper(t, linkScenarioBareFailed)
	if strings.Contains(out, "pointer=cleared") {
		t.Fatalf("libbpfgo cleared the pointer of a link whose Destroy failed: "+
			"the defect is fixed upstream, drop the zeroing in libbpfLink. Output:\n%s", out)
	}
	requireLinkHelperLines(t, out,
		"classic destroy=EBADF pointer=kept",
		"raw destroy=EBADF pointer=kept")
	switch {
	case strings.Contains(out, linkHelperSurvived):
		t.Log("Module.Close destroyed the freed links again and the process lived through it this time")
	case err != nil:
		// Any death counts: a use after free need not end in SIGSEGV. Both
		// pointer lines were printed, so the helper got as far as the close.
		t.Logf("Module.Close destroyed the freed links again and the process died of it (%v)", err)
	default:
		t.Fatalf("helper ended without closing the module and without a crash, output:\n%s", out)
	}
}

// runLinkHelper re-executes the test binary as the helper for scenario and
// returns its combined output and the error from waiting for it. It skips
// the calling test for anybody but root.
func runLinkHelper(t *testing.T, scenario string) (string, error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: loads the BPF object and attaches probes")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLibbpfLinkHelperProcess$")
	cmd.Env = append(os.Environ(), linkHelperEnv+"="+scenario)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// requireLinkHelperLines fails unless the helper printed every line of want.
// An exit status alone proves nothing: a helper whose test did not run at all
// exits 0 as well.
func requireLinkHelperLines(t *testing.T, out string, want ...string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	for _, line := range want {
		found := false
		for _, got := range lines {
			found = found || got == line
		}
		if !found {
			t.Errorf("helper did not print %q, output:\n%s", line, out)
		}
	}
}

// TestLibbpfLinkHelperProcess is the child of the tests above, not a test by
// itself. It attaches the two links of the scenario named in the environment,
// destroys them - with their fds closed first when the destroy is to fail -,
// prints for each what Destroy returned and what became of libbpfgo's pointer,
// closes the module and reports on stdout that it lived through that and how
// many of the module's fds are still open.
func TestLibbpfLinkHelperProcess(t *testing.T) {
	scenario := os.Getenv(linkHelperEnv)
	if scenario == "" {
		t.Skip("helper process only")
	}
	wrapped := scenario != linkScenarioBareFailed
	module, stage, err := loadConfiguredBPFModule(flags.NewFlags(), bpfSetupLog{warn: func(...any) {}})
	if err != nil {
		t.Fatalf("load the BPF object: %s: %v", stage, err)
	}
	links := []*realLink{
		attachRealLink(t, module, "classic", processExecProgName, wrapped),
		attachRealLink(t, module, "raw", taskRenameProgName, wrapped),
	}
	for _, link := range links {
		if scenario != linkScenarioWrappedClean {
			link.closeFDs(t)
		}
		fmt.Printf("%s destroy=%s pointer=%s\n", link.name, destroyResult(link.link.Destroy()), bpfLinkPointer(link.inner))
	}
	// The loaded object holds hundreds of program and map fds. Fewer means
	// bpfFDs no longer recognizes them, and its count after the close below
	// would say nothing.
	if open := len(bpfFDs(t)); open < 100 {
		t.Fatalf("only %d BPF fds are open before the module is closed", open)
	}
	module.Close()
	fmt.Println(linkHelperSurvived)
	fmt.Printf("bpf fds left=%d\n", len(bpfFDs(t)))
}

// realLink is one attached link of the helper process.
type realLink struct {
	// name is "classic" or "raw", the attach flavor.
	name string
	// link is what the helper destroys: ior's wrapper, or inner itself in the
	// bare scenario.
	link probemanager.Link
	// inner is libbpfgo's link, the one on the module's list.
	inner *bpf.BPFLink
	// fds are the fds the attach opened: the perf event and its BPF link for
	// a classic tracepoint, the BPF link alone for a raw one.
	fds []int
}

// attachRealLink attaches progName in the flavor name says - through ior's
// seam (libbpfTracepointModule) when wrapped, through libbpfgo otherwise - and
// notes which fds that opened.
func attachRealLink(t *testing.T, module *bpf.Module, name, progName string, wrapped bool) *realLink {
	t.Helper()
	before := linkFDs(t)
	attached := &realLink{name: name}
	if wrapped {
		attached.link, attached.inner = attachThroughIor(t, module, name, progName)
	} else {
		attached.inner = attachThroughLibbpfgo(t, module, name, progName)
		attached.link = attached.inner
	}
	for fd := range linkFDs(t) {
		if !before[fd] {
			attached.fds = append(attached.fds, fd)
		}
	}
	if len(attached.fds) == 0 {
		t.Fatalf("the %s attach of %s opened no perf event or BPF link fd", name, progName)
	}
	return attached
}

// attachThroughIor attaches the way a trace session does and returns the link
// ior hands out together with the libbpfgo link inside it. A link that is not
// a libbpfLink fails the helper: it would be handed out unprotected.
func attachThroughIor(t *testing.T, module *bpf.Module, name, progName string) (probemanager.Link, *bpf.BPFLink) {
	t.Helper()
	prog, err := libbpfTracepointModule{module: module}.GetProgram(progName)
	if err != nil {
		t.Fatalf("get program %s: %v", progName, err)
	}
	var link probemanager.Link
	if name == "raw" {
		link, err = prog.(probemanager.RawTracepointProgram).AttachRawTracepoint(taskRenameProbeName)
	} else {
		link, err = prog.AttachTracepoint("sched", "sched_process_exec")
	}
	if err != nil {
		t.Fatalf("attach %s: %v", progName, err)
	}
	wrapper, ok := link.(*libbpfLink)
	if !ok {
		t.Fatalf("the %s attach handed out a %T, want a *libbpfLink", name, link)
	}
	return link, wrapper.link.Load()
}

// attachThroughLibbpfgo attaches with libbpfgo alone and returns its link.
func attachThroughLibbpfgo(t *testing.T, module *bpf.Module, name, progName string) *bpf.BPFLink {
	t.Helper()
	prog, err := module.GetProgram(progName)
	if err != nil {
		t.Fatalf("get program %s: %v", progName, err)
	}
	var link *bpf.BPFLink
	if name == "raw" {
		link, err = prog.AttachRawTracepoint(taskRenameProbeName)
	} else {
		link, err = prog.AttachTracepoint("sched", "sched_process_exec")
	}
	if err != nil {
		t.Fatalf("attach %s: %v", progName, err)
	}
	return link
}

// linkFDs returns the open fds of this process that are a perf event or a BPF
// link, the two kinds of fd a tracepoint attach opens.
func linkFDs(t *testing.T) map[int]bool {
	t.Helper()
	return openFDs(t, func(target string) bool {
		return target == "anon_inode:bpf_link" || target == "anon_inode:[perf_event]"
	})
}

// bpfFDs returns the open fds of this process that libbpf opened for the
// module: programs, maps, BTF, links and perf events.
func bpfFDs(t *testing.T) map[int]bool {
	t.Helper()
	return openFDs(t, func(target string) bool {
		return strings.HasPrefix(target, "anon_inode:bpf") || target == "anon_inode:btf" ||
			target == "anon_inode:[perf_event]"
	})
}

// openFDs returns the open fds of this process whose /proc/self/fd target
// matches.
func openFDs(t *testing.T, matches func(target string) bool) map[int]bool {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("list the open fds: %v", err)
	}
	fds := map[int]bool{}
	for _, entry := range entries {
		// The fd of this very listing is closed by now and has no target.
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if err != nil || !matches(target) {
			continue
		}
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatalf("fd entry %q is not a number", entry.Name())
		}
		fds[fd] = true
	}
	return fds
}

// closeFDs closes the link's fds behind libbpf's back. That detaches the
// program and makes the destroy that follows fail with EBADF.
func (l *realLink) closeFDs(t *testing.T) {
	t.Helper()
	for _, fd := range l.fds {
		if err := syscall.Close(fd); err != nil {
			t.Fatalf("close fd %d of the %s link: %v", fd, l.name, err)
		}
	}
}

// destroyResult names what a Destroy returned.
func destroyResult(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, syscall.EBADF):
		return "EBADF"
	}
	return "other(" + err.Error() + ")"
}

// bpfLinkPointer says whether libbpfgo's private pointer to the C link, the
// one Module.Close tests (module.go, line 195), is still set. reflect may read
// an unexported field; "unknown" means libbpfgo renamed it, or that there is
// no link to look at.
func bpfLinkPointer(link *bpf.BPFLink) string {
	if link == nil {
		return "unknown"
	}
	field := reflect.ValueOf(link).Elem().FieldByName("link")
	if !field.IsValid() || field.Kind() != reflect.Pointer {
		return "unknown"
	}
	if field.IsNil() {
		return "cleared"
	}
	return "kept"
}

// TestSkippedRunsAreReadFromReallyAttachedPrograms loads the real BPF object,
// attaches a classic and a raw tracepoint program through ior's seam and
// reads their recursion_misses (task 723): the seam lists exactly the two as
// attached, the kernel answers for each with a count it reports (on a kernel
// from 6.7 on; an older one may end its bpf_prog_info before the field), a
// second read through the same reader works as the first did, and the
// counter built over the seam sweeps them. Destroying the links empties the
// list of attached programs, but not the one a fold asks
// (requireDetachedProgramsAsked). It logs what one read costs, the figure
// behind the cost notes in skipped_run_counter.go.
func TestSkippedRunsAreReadFromReallyAttachedPrograms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: loads the BPF object and attaches probes")
	}
	module, stage, err := loadConfiguredBPFModule(flags.NewFlags(), bpfSetupLog{warn: func(...any) {}})
	if err != nil {
		t.Fatalf("load the BPF object: %s: %v", stage, err)
	}
	// Closed here at the latest, or by requireDetachedProgramsAsked: a
	// libbpfgo module must not be closed twice.
	closeModule := sync.OnceFunc(func() { closeLibbpfModule(module) })
	defer closeModule()
	classic, _ := attachThroughIor(t, module, "classic", processExecProgName)
	raw, _ := attachThroughIor(t, module, "raw", taskRenameProgName)
	attached := func() []int { return libbpfAttachedProgramFDs(module) }
	fds := attached()
	if len(fds) != 2 || fds[0] == fds[1] {
		t.Fatalf("attached programs = %v, want the two just attached", fds)
	}
	reader := newProgMissesReader()
	requireMissesReported(t, reader, fds)
	requireMissesReported(t, reader, fds)
	counter := requireFoldQuestionsAnswered(t, module, reader, fds)
	logMissesReadCost(t, reader, fds[0])
	for name, link := range map[string]probemanager.Link{"classic": classic, "raw": raw} {
		if err := link.Destroy(); err != nil {
			t.Fatalf("destroy the %s link: %v", name, err)
		}
	}
	if left := attached(); left != nil {
		t.Fatalf("programs still listed as attached after their links were destroyed: %v", left)
	}
	requireDetachedProgramsAsked(t, module, counter, closeModule)
}

// requireFoldQuestionsAnswered builds the skipped-run counter over the
// attached programs fds of TestSkippedRunsAreReadFromReallyAttachedPrograms
// and checks what the drop monitor and a fold ask of it: a full sweep works,
// the seam names the raw program under its tracepoint alone and both
// programs for a question naming both tracepoints, and a fold's question
// about the classic program is answered. It returns the counter for the
// checks made after the links are destroyed.
func requireFoldQuestionsAnswered(t *testing.T, module *bpf.Module, reader *progMissesReader, fds []int) *skippedRunCounter {
	t.Helper()
	attached := func() []int { return libbpfAttachedProgramFDs(module) }
	attachedOn := func(tracepoints []string) []int { return libbpfAttachedProgramFDsOn(module, tracepoints) }
	counter, err := newSkippedRunCounter(attached, attachedOn, reader.misses, bootClockNs)
	if err != nil {
		t.Fatalf("a counter over the attached programs: %v", err)
	}
	if total, err := counter.Total(); err != nil {
		t.Fatalf("sweep: %d, %v", total, err)
	}
	// A fold asks by tracepoint name: the raw program is listed under its
	// tracepoint alone, and both answer a question naming both.
	if on := attachedOn([]string{taskRenameProbeName}); len(on) != 1 || !slices.Contains(fds, on[0]) {
		t.Fatalf("programs on %s = %v, want one of %v", taskRenameProbeName, on, fds)
	}
	if on := attachedOn([]string{processExecProbeName, taskRenameProbeName}); len(on) != 2 {
		t.Fatalf("programs on both tracepoints = %v, want the two attached", on)
	}
	if _, _, err := counter.SkippedSince([]string{processExecProbeName}, 1, bootClockNs()); err != nil {
		t.Fatalf("a fold's question about the classic program: %v", err)
	}
	return counter
}

// requireDetachedProgramsAsked checks, after the links of the two programs
// of TestSkippedRunsAreReadFromReallyAttachedPrograms were destroyed, what a
// fold decided before the probe change is stamped relies on
// (attachedProgramSet): the programs are still named for their tracepoints,
// the kernel still answers for them - a destroyed link leaves the program's
// fd open - and once the module is closed (closeModule, closeLibbpfModule)
// nothing of it is named any more.
func requireDetachedProgramsAsked(t *testing.T, module *bpf.Module, counter *skippedRunCounter, closeModule func()) {
	t.Helper()
	both := []string{processExecProbeName, taskRenameProbeName}
	if on := libbpfAttachedProgramFDsOn(module, both); len(on) != 2 {
		t.Fatalf("programs once on both tracepoints = %v, want the two detached ones", on)
	}
	if _, _, err := counter.SkippedSince(both, 1, bootClockNs()); err != nil {
		t.Fatalf("a fold's question about the detached programs: %v", err)
	}
	closeModule()
	if on := libbpfAttachedProgramFDsOn(module, both); on != nil {
		t.Fatalf("programs named after their module was closed: %v", on)
	}
}

// requireMissesReported reads the skipped runs of every program of fds and
// fails on an error, and on a count the kernel did not report although its
// release says it counts them. Called twice with one reader it also pins
// that the reader's buffer is fit for a second call (progMissesReader.misses
// clears what the first one left in it).
func requireMissesReported(t *testing.T, reader *progMissesReader, fds []int) {
	t.Helper()
	mustReport := kernelCountsSkippedRuns(runningKernelRelease())
	for _, fd := range fds {
		misses, reported, err := reader.misses(fd)
		if err != nil {
			t.Fatalf("read the skipped runs of program fd %d: %v", fd, err)
		}
		if mustReport && !reported {
			t.Fatalf("kernel %s did not report recursion_misses for program fd %d", runningKernelRelease(), fd)
		}
		t.Logf("program fd %d: recursion_misses=%d reported=%v", fd, misses, reported)
	}
}

// logMissesReadCost logs the time of one read of a program's skipped runs,
// averaged over many: what a sweep costs per attached program on this host.
func logMissesReadCost(t *testing.T, reader *progMissesReader, fd int) {
	t.Helper()
	const reads = 20000
	start := time.Now()
	for range reads {
		if _, _, err := reader.misses(fd); err != nil {
			t.Fatalf("read the skipped runs of program fd %d: %v", fd, err)
		}
	}
	perRead := time.Since(start) / reads
	t.Logf("one read: %v on %d possible CPUs; a sweep of 242 attached programs (a default run): %v, of 8: %v",
		perRead, possibleCPUs(t), 242*perRead, 8*perRead)
}

// possibleCPUs returns the number of CPUs the kernel calls possible, which
// is what one read loops over (bpf_prog_get_stats); 0 when it cannot be told.
func possibleCPUs(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 0
	}
	// "0-7", or "0" on a single CPU: the last number is the highest index.
	last := strings.TrimSpace(string(raw))
	if i := strings.LastIndexAny(last, "-,"); i >= 0 {
		last = last[i+1:]
	}
	n, err := strconv.Atoi(last)
	if err != nil {
		return 0
	}
	return n + 1
}

// noopTracepointProgram attaches an already loaded program the way libbpf
// does: through one perf event, on CPU 0.
type noopTracepointProgram struct{ fd int }

func (p noopTracepointProgram) AttachTracepoint(_, name string) (probemanager.Link, error) {
	id, err := tracepointID(name)
	if err != nil {
		return nil, err
	}
	event, err := openTracepointEvent(id, 0)
	if err != nil {
		return nil, err
	}
	link := &companionLink{Link: nopLink{}, fds: []int{event}}
	if err := unix.IoctlSetInt(event, unix.PERF_EVENT_IOC_SET_BPF, p.fd); err != nil {
		return nil, errors.Join(err, link.Destroy())
	}
	return link, nil
}

type nopLink struct{}

func (nopLink) Destroy() error { return nil }

type oneProgramAttacher struct{ prog probemanager.Program }

func (a oneProgramAttacher) GetProgram(string) (probemanager.Program, error) { return a.prog, nil }

// TestEnterProgramsRunOffCPU0: whatever kernel this is, a sys_enter program
// attached through the session's attacher runs on a CPU other than 0. On a
// kernel with the defect described in percpu_enter.go that takes the
// companion events; the log says which kind of kernel it was.
func TestEnterProgramsRunOffCPU0(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: loads and attaches a BPF program")
	}
	if cpus, err := onlineCPUs(); err != nil || len(cpus) < 2 {
		t.Logf("nothing to test with the CPUs %v (%v)", cpus, err)
		return
	}
	affected, err := cpu0OnlyEnterPrograms()
	if err != nil {
		t.Fatalf("cpu0OnlyEnterPrograms() = %v", err)
	}
	t.Logf("kernel %s runs enter programs on CPU 0 only: %v", runningKernelRelease(), affected)

	stats, err := enableBPFRunStats()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs([]int{stats})
	fd, err := loadNoopTracepointProgram()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs([]int{fd})
	attacher := withPerCPUEnterEvents(oneProgramAttacher{noopTracepointProgram{fd}}, runningKernelRelease(),
		func(args ...any) { t.Error(args...) })
	prog, err := attacher.GetProgram("handle_" + probeTracepoint)
	if err != nil {
		t.Fatal(err)
	}
	link, err := prog.AttachTracepoint("syscalls", probeTracepoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := callProbeSyscallOffCPU0(); err != nil {
		t.Fatal(err)
	}
	if runs, err := bpfProgRunCount(fd); err != nil || runs == 0 {
		t.Errorf("the program ran %d times (%v), want once", runs, err)
	}
	if err := link.Destroy(); err != nil {
		t.Errorf("Destroy() = %v", err)
	}
}

// probeTracepoint is the tracepoint the test below uses. fsopen(NULL, 0)
// always fails without any effect, takes the kernel's copying path, and hardly
// anything else on a host calls it.
const probeTracepoint = "sys_enter_fsopen"

// cpu0OnlyEnterPrograms asks the running kernel whether it has the defect of
// percpu_enter.go: it attaches a program that does nothing to probeTracepoint the way libbpf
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
