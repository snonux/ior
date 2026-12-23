package internal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"git.buetow.org/ior/internal/probemanager"

	"golang.org/x/sys/unix"
)

// recordingLink notes whether its companions were still open when it went.
type recordingLink struct {
	destroyed int
	onDestroy func()
	err       error
}

func (l *recordingLink) Destroy() error {
	l.destroyed++
	if l.onDestroy != nil {
		l.onDestroy()
	}
	return l.err
}

type stubProgram struct {
	link probemanager.Link
	err  error
}

func (p stubProgram) AttachTracepoint(_, _ string) (probemanager.Link, error) { return p.link, p.err }

type stubAttacher map[string]probemanager.Program

func (a stubAttacher) GetProgram(name string) (probemanager.Program, error) {
	if prog, ok := a[name]; ok {
		return prog, nil
	}
	return nil, errors.New("no such program")
}

func fdIsOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

func openNullFD(t *testing.T) int {
	t.Helper()
	fd, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// Only the enter programs get companions; they stay until the program is
// detached, and the link's error is passed on.
func TestPerCPUEnterAttacherTiesCompanionsToTheEnterLink(t *testing.T) {
	fd := openNullFD(t)
	detachFailed := errors.New("detach failed")
	inner := &recordingLink{err: detachFailed}
	inner.onDestroy = func() {
		if !fdIsOpen(fd) {
			t.Error("the companion was closed before the program was detached")
		}
	}
	exit := stubProgram{link: &recordingLink{}}
	var asked []string
	attacher := perCPUEnterAttacher{
		Attacher: stubAttacher{"handle_sys_enter_openat": stubProgram{link: inner}, "handle_sys_exit_openat": exit},
		companions: func(tracepoint string) ([]int, error) {
			asked = append(asked, tracepoint)
			return []int{fd}, nil
		},
		warn: func(args ...any) { t.Error(args...) },
	}

	if prog, err := attacher.GetProgram("handle_sys_exit_openat"); err != nil || prog != probemanager.Program(exit) {
		t.Fatalf("GetProgram(exit) = %v, %v, want the inner program", prog, err)
	}
	if _, err := attacher.GetProgram("handle_sys_enter_absent"); err == nil {
		t.Fatal("GetProgram(absent) succeeded")
	}
	prog, err := attacher.GetProgram("handle_sys_enter_openat")
	if err != nil {
		t.Fatal(err)
	}
	link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []string{"sys_enter_openat"}) {
		t.Fatalf("companions asked for %v", asked)
	}
	if err := link.Destroy(); !errors.Is(err, detachFailed) {
		t.Fatalf("Destroy() = %v, want %v", err, detachFailed)
	}
	if inner.destroyed != 1 || fdIsOpen(fd) {
		t.Fatalf("link destroyed %d times, companion open: %v", inner.destroyed, fdIsOpen(fd))
	}
}

// A failed attach opens no companions; failed companions leave the link, and
// those that did open, in place and are reported.
func TestPerCPUEnterAttacherFailures(t *testing.T) {
	attachFailed := errors.New("no tracepoint")
	warned := ""
	fd := openNullFD(t)
	inner := &recordingLink{}
	attacher := perCPUEnterAttacher{
		Attacher: stubAttacher{
			"handle_sys_enter_a": stubProgram{err: attachFailed},
			"handle_sys_enter_b": stubProgram{link: inner},
		},
		companions: func(tracepoint string) ([]int, error) {
			if tracepoint == "sys_enter_a" {
				t.Error("companions opened for a failed attach")
			}
			return []int{fd}, errors.New("too many open files")
		},
		warn: func(args ...any) { warned += fmt.Sprint(args...) },
	}
	a, _ := attacher.GetProgram("handle_sys_enter_a")
	if link, err := a.AttachTracepoint("syscalls", "sys_enter_a"); link != nil || !errors.Is(err, attachFailed) {
		t.Fatalf("AttachTracepoint(a) = %v, %v", link, err)
	}
	b, _ := attacher.GetProgram("handle_sys_enter_b")
	link, err := b.AttachTracepoint("syscalls", "sys_enter_b")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warned, "sys_enter_b") || !strings.Contains(warned, "too many open files") {
		t.Errorf("warning = %q", warned)
	}
	if err := link.Destroy(); err != nil || inner.destroyed != 1 || fdIsOpen(fd) {
		t.Fatalf("Destroy() = %v, destroyed %d times, companion open: %v", err, inner.destroyed, fdIsOpen(fd))
	}
}

func TestTracepointCopiesUserReadsTheFormat(t *testing.T) {
	root := t.TempDir()
	orig := tracefsRoots
	tracefsRoots = []string{filepath.Join(root, "absent"), root}
	t.Cleanup(func() { tracefsRoots = orig })
	const plain = "\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;\n"
	for name, format := range map[string]string{
		"sys_enter_plain":  plain,
		"sys_enter_copies": plain + "\tfield:__data_loc char[] __filename_val;\toffset:48;\tsize:4;\tsigned:0;\n",
	} {
		dir := filepath.Join(root, "events", "syscalls", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "format"), []byte(format), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := tracepointCopiesUser(name); err != nil || got != (name == "sys_enter_copies") {
			t.Errorf("tracepointCopiesUser(%s) = %v, %v", name, got, err)
		}
	}
	if _, err := tracepointCopiesUser("sys_enter_absent"); err == nil {
		t.Error("tracepointCopiesUser(absent) succeeded")
	}
}

func TestParseCPUList(t *testing.T) {
	for list, want := range map[string][]int{"0\n": {0}, "0-3,8": {0, 1, 2, 3, 8}, "": nil, "0-x": nil} {
		got, err := parseCPUList(list)
		if !slices.Equal(got, want) || (err != nil) != (want == nil) {
			t.Errorf("parseCPUList(%q) = %v, %v, want %v", list, got, err, want)
		}
	}
}

// Only a kernel known to be sound goes without the wrapper.
func TestWithPerCPUEnterEventsGoesByTheKernel(t *testing.T) {
	for release, wrapped := range map[string]bool{
		"7.0.0-1020-azure": true, "7.1.6": true, "6.8.0-31-generic": true, "": true,
		"7.2.5-200.fc44.x86_64": false, "8.0.1": false,
	} {
		_, got := withPerCPUEnterEvents(stubAttacher{}, release, nil).(perCPUEnterAttacher)
		if got != wrapped {
			t.Errorf("kernel %q: wrapped = %v, want %v", release, got, wrapped)
		}
	}
}
