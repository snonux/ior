package integrationtests

import (
	"syscall"
	"testing"
)

// runOpenFlagsScenario traces "open-flags-filter" under -open-flags value.
func runOpenFlagsScenario(t *testing.T, value string, want, absent []ExpectedEvent) {
	t.Helper()
	args := []string{"-open-flags", value, "-trace-syscalls", "openat,creat,read,write,close"}
	result, _ := runScenarioResultWithIorArgs(t, "open-flags-filter", want, args)
	AssertEventsAbsent(t, result, absent)
}

func openFlagsEvent(path, tracepoint string) ExpectedEvent {
	return ExpectedEvent{PathContains: path, Tracepoint: tracepoint, Comm: "ioworkload", MinCount: 1}
}

// -open-flags selects every call on a matching file, not only its open: the
// write and close rows carry the flags the descriptor was opened with.
func TestOpenFlagsFilterKeepsAllCallsOnMatchingFiles(t *testing.T) {
	write := openFlagsEvent("flags-written.txt", "enter_write")
	write.Flags = &ExpectedFlags{AccessMode: ptrTo(syscall.O_WRONLY), Set: syscall.O_CREAT | syscall.O_CLOEXEC}
	runOpenFlagsScenario(t, "O_WRONLY,O_CREAT",
		[]ExpectedEvent{
			openFlagsEvent("flags-written.txt", "enter_openat"),
			write,
			openFlagsEvent("flags-written.txt", "enter_close"),
			openFlagsEvent("flags-creat.txt", "enter_creat"),
			openFlagsEvent("flags-creat.txt", "enter_close"),
		},
		[]ExpectedEvent{{PathContains: "flags-read.txt"}, {PathContains: "flags-exclusive.txt"}})
}

// O_RDONLY is zero, so it must select by access mode instead of by bit.
func TestOpenFlagsFilterSelectsReadOnlyFiles(t *testing.T) {
	runOpenFlagsScenario(t, "rdonly",
		[]ExpectedEvent{
			openFlagsEvent("flags-read.txt", "enter_openat"),
			openFlagsEvent("flags-read.txt", "enter_read"),
			openFlagsEvent("flags-read.txt", "enter_close"),
		},
		[]ExpectedEvent{{PathContains: "flags-written.txt"}, {PathContains: "flags-exclusive.txt"}, {PathContains: "flags-creat.txt"}})
}

// "!" excludes a flag, and the descriptorless failed O_EXCL open is judged by
// the flags it asked for.
func TestOpenFlagsFilterExcludesAndSeesFailedOpens(t *testing.T) {
	runOpenFlagsScenario(t, "O_CREAT,!O_CLOEXEC",
		[]ExpectedEvent{
			openFlagsEvent("flags-exclusive.txt", "enter_openat"),
			openFlagsEvent("flags-creat.txt", "enter_creat"),
		},
		[]ExpectedEvent{{PathContains: "flags-written.txt"}, {PathContains: "flags-read.txt"}})
}
