package internal

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"git.buetow.org/ior/internal/event"
	"git.buetow.org/ior/internal/file"
	"git.buetow.org/ior/internal/types"
)

// defaultPid and defaultTid lie above every possible pid (absentPidBase, task
// zs2): the fixtures resolve untraced descriptors through procfs and expect no
// such process, while pid 10 and 11 are kernel threads on most hosts and real
// processes in a container.
const (
	defaulTime   = 1234567
	defaultPid   = absentPidBase + 10
	defaultTid   = absentPidBase + 11
	defaultDirfd = -100
)

type testData struct {
	// All the raw tracepoints sent to the event loop
	rawTracepoints [][]byte
	// Validation functions to be called on the event loop output
	validates []func(t *testing.T, el *eventLoop, ev *event.Pair)
}

type synchronizedPair struct {
	pair *event.Pair
	ack  chan struct{}
}

func TestEventloop(t *testing.T) {
	testTable := map[string]testData{
		"OpenEventTest1":       makeOpenEventTestData1(t),
		"OpenEventTest2":       makeOpenEventTestData2(t),
		"OpenEventTest3":       makeOpenEventTestData3(t),
		"OpenEventFailureTest": makeOpenEventFailureTestData(t),
		// FdEvent tests
		"ReadEventTest":            makeReadEventTestData(t),
		"WriteEventTest":           makeWriteEventTestData(t),
		"CloseEventTest":           makeCloseEventTestData(t),
		"CloseRangeEventTest":      makeCloseRangeEventTestData(t),
		"CloseRangeFailureTest":    makeCloseRangeFailureTestData(t),
		"CloseFailureTest":         makeCloseFailureTestData(t),
		"FsyncEventTest":           makeFsyncEventTestData(t),
		"SyncFileRangeEventTest":   makeSyncFileRangeEventTestData(t),
		"SyncFileRangeFailureTest": makeSyncFileRangeFailureTestData(t),
		"CopyFileRangeEventTest":   makeCopyFileRangeEventTestData(t),
		"PidfdGetfdEventTest":      makePidfdGetfdEventTestData(t),
		"PidfdGetfdFailureTest":    makePidfdGetfdFailureTestData(t),
		"MmapEventTest":            makeMmapEventTestData(t),
		"MsyncEventTest":           makeMsyncEventTestData(t),
		"FtruncateEventTest":       makeFtruncateEventTestData(t),
		// PathEvent tests
		"MkdirEventTest":       makeMkdirEventTestData(t),
		"UnlinkEventTest":      makeUnlinkEventTestData(t),
		"CreatEventTest":       makeCreatEventTestData(t),
		"FailedCreatEventTest": makeFailedCreatEventTestData(t),
		"StatEventTest":        makeStatEventTestData(t),
		"AccessEventTest":      makeAccessEventTestData(t),
		// NameEvent tests
		"RenameEventTest":  makeRenameEventTestData(t),
		"LinkEventTest":    makeLinkEventTestData(t),
		"SymlinkEventTest": makeSymlinkEventTestData(t),
		// NullEvent tests
		"SyncEventTest":            makeSyncEventTestData(t),
		"GetcwdEventTest":          makeGetcwdEventTestData(t),
		"GetcwdFailureEventTest":   makeGetcwdFailureEventTestData(t),
		"IoUringSetupEventTest":    makeIoUringSetupEventTestData(t),
		"IoUringSetupFailureTest":  makeIoUringSetupFailureTestData(t),
		"IoUringEnterEventTest":    makeIoUringEnterEventTestData(t),
		"IoUringRegisterEventTest": makeIoUringRegisterEventTestData(t),
		// Dup3Event tests
		"Dup3EventTest":       makeDup3EventTestData(t),
		"Dup3WithCloexecTest": makeDup3WithCloexecTestData(t),
		"Dup2Test":            makeDup2TestData(t),
		// FcntlEvent tests
		"FcntlSetFlagsTest":         makeFcntlSetFlagsTestData(t),
		"FcntlDupfdTest":            makeFcntlDupfdTestData(t),
		"FcntlDupfdCloexecTest":     makeFcntlDupfdCloexecTestData(t),
		"FcntlErrorTest":            makeFcntlErrorTestData(t),
		"FcntlInvalidFdTest":        makeFcntlInvalidFdTestData(t),
		"NameToHandleAtTest":        makeNameToHandleAtTestData(t),
		"NameToHandleAtFailureTest": makeNameToHandleAtFailureTestData(t),
		// FD Lifecycle tests
		"FdLifecycleTest": makeFdLifecycleTestData(t),
		"FdDupTest":       makeFdDupTestData(t),
		"MultipleFdsTest": makeMultipleFdsTestData(t),
		// Edge case tests
		"ExitOnlyTest":       makeExitOnlyEventTestData(t),
		"EnterOnlyTest":      makeEnterOnlyEventTestData(t),
		"MismatchedPairTest": makeMismatchedPairEventTestData(t),
		"OutOfOrderTest":     makeOutOfOrderEventTestData(t),
		"CrossThreadTest":    makeCrossThreadEventTestData(t),
	}

	for testName, td := range testTable {
		t.Run(testName, func(t *testing.T) {
			// Create a fresh eventloop for each test
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			inCh := make(chan []byte)
			outCh := make(chan synchronizedPair)

			el := mustNewEventLoop(t, eventLoopConfig{})
			el.printCb = func(ev *event.Pair) {
				next := synchronizedPair{pair: ev, ack: make(chan struct{})}
				outCh <- next
				<-next.ack
			}
			go el.run(ctx, inCh)

			go func() {
				defer close(inCh)
				for _, raw := range td.rawTracepoints {
					t.Log("Sending raw tracepoint", raw, "simulating BPF sending this")
					inCh <- raw
				}
			}()
			for _, validate := range td.validates {
				next := <-outCh
				func() {
					defer close(next.ack)
					ep := next.pair
					t.Log("Received", ep)
					validate(t, el, ep)
				}()
			}
			waitForEventLoopDone(t, el, 250*time.Millisecond)
			select {
			case next := <-outCh:
				close(next.ack)
				t.Errorf("Expected no more events but got '%v'", next.pair)
			default:
			}

			// Special checks for edge case tests
			switch testName {
			case "EnterOnlyTest":
				// Verify enter events are still pending
				// Only the OpenEvent is guaranteed to be stored (FdEvent requires comm name)
				verifyEnterEventPending(t, el, defaultTid)
			case "MismatchedPairTest":
				// Verify mismatch counter was incremented
				if el.numTracepointMismatches < 2 {
					t.Errorf("Expected at least 2 tracepoint mismatches but got %d", el.numTracepointMismatches)
				}
			}
		})
	}
}

func waitForEventLoopDone(t *testing.T, el *eventLoop, timeout time.Duration) {
	t.Helper()
	select {
	case <-el.done:
	case <-time.After(timeout):
		t.Fatal("timed out waiting for event loop to finish")
	}
}

func TestHandleFdExitCloseClearsProcFdCache(t *testing.T) {
	el := mustNewEventLoop(t, eventLoopConfig{})
	pid := uint32(1001)
	fd := int32(55)

	el.fdState().setProcFdCache(fd, pid, file.NewFd(fd, "stale", syscall.O_RDONLY))
	verifyProcFdCached(t, el, pid, fd)

	enter := &types.FdEvent{
		TraceId: types.SYS_ENTER_CLOSE,
		Pid:     pid,
		Tid:     pid,
		Fd:      fd,
	}
	// close's exit tracepoint is a ret_event (UNCLASSIFIED); a successful
	// close returns 0, which is what triggers proc-fd-cache eviction.
	exit := &types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_CLOSE,
		Pid:       pid,
		Tid:       pid,
		Ret:       0,
	}
	ep := &event.Pair{EnterEv: enter, ExitEv: exit}

	if ok := el.handleFdExit(ep, enter); !ok {
		t.Fatal("handleFdExit(close) returned false")
	}
	verifyProcFdNotCached(t, el, pid, fd)
}

func TestApplyFdCloseStateFollowsLinuxCloseSemantics(t *testing.T) {
	const (
		pid      = uint32(1002)
		fd       = int32(56)
		filename = "/tmp/close-return.txt"
	)
	cases := []struct {
		name        string
		ret         int64
		wantEvicted bool
	}{
		{name: "success", ret: 0, wantEvicted: true},
		{name: "EINTR", ret: -int64(syscall.EINTR), wantEvicted: true},
		{name: "EIO", ret: -int64(syscall.EIO), wantEvicted: true},
		{name: "EBADF", ret: -int64(syscall.EBADF), wantEvicted: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			el := mustNewEventLoop(t, eventLoopConfig{})
			tracked := file.NewFd(fd, filename, syscall.O_RDONLY)
			el.fdState().set(fd, pid, tracked)
			el.fdState().setProcFdCache(fd, pid, tracked)

			ep := &event.Pair{
				EnterEv: &types.FdEvent{
					TraceId: types.SYS_ENTER_CLOSE,
					Pid:     pid,
					Tid:     pid,
					Fd:      fd,
				},
				ExitEv: &types.RetEvent{
					EventType: types.EXIT_RET_EVENT,
					TraceId:   types.SYS_EXIT_CLOSE,
					Pid:       pid,
					Tid:       pid,
					Ret:       tc.ret,
				},
			}

			el.applyFdCloseState(ep, fd, pid, 0)

			if tc.wantEvicted {
				verifyFdNotTracked(t, el, pid, fd)
				verifyProcFdNotCached(t, el, pid, fd)
				return
			}
			verifyFileDescriptor(t, el, pid, fd, filename)
			verifyProcFdCached(t, el, pid, fd)
		})
	}
}

func TestHandleTwoFdExitCloseRangeClearsProcFdCacheRange(t *testing.T) {
	el := mustNewEventLoop(t, eventLoopConfig{})
	pid := uint32(2002)

	el.fdState().setProcFdCache(10, pid, file.NewFd(10, "keep-below", syscall.O_RDONLY))
	el.fdState().setProcFdCache(20, pid, file.NewFd(20, "drop", syscall.O_RDONLY))
	el.fdState().setProcFdCache(30, pid, file.NewFd(30, "drop", syscall.O_RDONLY))
	el.fdState().setProcFdCache(40, pid, file.NewFd(40, "keep-above", syscall.O_RDONLY))
	el.fdState().setProcFdCache(20, pid+1, file.NewFd(20, "other-pid", syscall.O_RDONLY))

	// close_range(20, 30, 0): only the inclusive [20,30] window for pid is evicted.
	enter := &types.TwoFdEvent{
		EventType: types.ENTER_TWO_FD_EVENT,
		TraceId:   types.SYS_ENTER_CLOSE_RANGE,
		Pid:       pid,
		Tid:       pid,
		FdA:       20,
		FdB:       30,
		Extra:     0,
	}
	exit := &types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_CLOSE_RANGE,
		Pid:       pid,
		Tid:       pid,
		Ret:       0,
	}
	ep := &event.Pair{EnterEv: enter, ExitEv: exit}

	if ok := el.handleTwoFdExit(ep, enter); !ok {
		t.Fatal("handleTwoFdExit(close_range) returned false")
	}

	verifyProcFdCached(t, el, pid, 10)
	verifyProcFdNotCached(t, el, pid, 20)
	verifyProcFdNotCached(t, el, pid, 30)
	verifyProcFdCached(t, el, pid, 40)
	verifyProcFdCached(t, el, pid+1, 20)
}

func TestHandleTwoFdExitCloseRangeCloexecKeepsFds(t *testing.T) {
	el := mustNewEventLoop(t, eventLoopConfig{})
	el.fdState().set(4, 3003, file.NewFd(4, "below-range", syscall.O_RDONLY))
	el.fdState().set(5, 3003, file.NewFd(5, "stays-open", syscall.O_RDONLY))
	el.fdState().set(6, 3003, file.NewFd(6, "stays-open", syscall.O_RDONLY))
	el.fdState().set(9, 3003, file.NewFd(9, "above-range", syscall.O_RDONLY))
	el.fdState().set(5, 4004, file.NewFd(5, "other-pid", syscall.O_RDONLY))
	el.fdState().setProcFdCache(7, 3003, file.NewFd(7, "cached-in-range", syscall.O_RDONLY))
	el.fdState().setProcFdCache(9, 3003, file.NewFd(9, "cached-above-range", syscall.O_RDONLY))
	el.fdState().setProcFdCache(7, 4004, file.NewFd(7, "cached-other-pid", syscall.O_RDONLY))

	// close_range(5, 8, CLOSE_RANGE_CLOEXEC): the kernel only marks the fds
	// close-on-exec, so they remain open and must stay tracked.
	enter := &types.TwoFdEvent{
		EventType: types.ENTER_TWO_FD_EVENT,
		TraceId:   types.SYS_ENTER_CLOSE_RANGE,
		Pid:       3003,
		Tid:       3003,
		FdA:       5,
		FdB:       8,
		Extra:     closeRangeCloexec,
	}
	exit := &types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_CLOSE_RANGE,
		Pid:       3003,
		Tid:       3003,
		Ret:       0,
	}
	ep := &event.Pair{EnterEv: enter, ExitEv: exit}

	if ok := el.handleTwoFdExit(ep, enter); !ok {
		t.Fatal("handleTwoFdExit(close_range cloexec) returned false")
	}

	verifyFileDescriptor(t, el, 3003, 5, "stays-open")
	verifyFileDescriptor(t, el, 3003, 6, "stays-open")
	for _, fd := range []int32{5, 6} {
		tracked, ok := el.fdState().get(fd, 3003)
		if !ok {
			t.Fatalf("fd %d was not retained", fd)
		}
		if !tracked.Flags().Is(syscall.O_CLOEXEC) {
			t.Errorf("fd %d flags = %s, want O_CLOEXEC", fd, tracked.Flags())
		}
	}
	for _, tc := range []struct {
		pid uint32
		fd  int32
	}{
		{pid: 3003, fd: 4},
		{pid: 3003, fd: 9},
		{pid: 4004, fd: 5},
	} {
		tracked, ok := el.fdState().get(tc.fd, tc.pid)
		if !ok {
			t.Fatalf("fd %d for pid %d was not retained", tc.fd, tc.pid)
		}
		if tracked.Flags().Is(syscall.O_CLOEXEC) {
			t.Errorf("fd %d for pid %d unexpectedly gained O_CLOEXEC", tc.fd, tc.pid)
		}
	}
	for _, tc := range []struct {
		pid         uint32
		fd          int32
		wantCloexec bool
	}{
		{pid: 3003, fd: 7, wantCloexec: true},
		{pid: 3003, fd: 9, wantCloexec: false},
		{pid: 4004, fd: 7, wantCloexec: false},
	} {
		cached, ok := el.fdState().cachedProcFdFile(tc.fd, tc.pid)
		if !ok {
			t.Fatalf("cached fd %d for pid %d was not retained", tc.fd, tc.pid)
		}
		if got := cached.Flags().Is(syscall.O_CLOEXEC); got != tc.wantCloexec {
			t.Errorf("cached fd %d for pid %d O_CLOEXEC = %t, want %t",
				tc.fd, tc.pid, got, tc.wantCloexec)
		}
	}
}

func TestHandleTwoFdExitCloseRangeUnboundedClosesAll(t *testing.T) {
	el := mustNewEventLoop(t, eventLoopConfig{})
	el.fdState().set(2, 4004, file.NewFd(2, "keep-below", syscall.O_RDONLY))
	el.fdState().set(7, 4004, file.NewFd(7, "drop", syscall.O_RDONLY))
	el.fdState().set(900, 4004, file.NewFd(900, "drop-high", syscall.O_RDONLY))

	// close_range(3, ~0U, 0): the unsigned UINT_MAX upper bound arrives as a
	// negative __s32, meaning "close everything from fd 3 up".
	enter := &types.TwoFdEvent{
		EventType: types.ENTER_TWO_FD_EVENT,
		TraceId:   types.SYS_ENTER_CLOSE_RANGE,
		Pid:       4004,
		Tid:       4004,
		FdA:       3,
		FdB:       -1,
		Extra:     0,
	}
	exit := &types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_CLOSE_RANGE,
		Pid:       4004,
		Tid:       4004,
		Ret:       0,
	}
	ep := &event.Pair{EnterEv: enter, ExitEv: exit}

	if ok := el.handleTwoFdExit(ep, enter); !ok {
		t.Fatal("handleTwoFdExit(close_range unbounded) returned false")
	}

	verifyFileDescriptor(t, el, 4004, 2, "keep-below")
	verifyFdNotTracked(t, el, 4004, 7)
	verifyFdNotTracked(t, el, 4004, 900)
}

func TestFreezePairForEmissionCopiesFdFile(t *testing.T) {
	el := mustNewEventLoop(t, eventLoopConfig{})
	fdFile := file.NewFd(9, "/tmp/x", syscall.O_RDONLY)
	ep := event.NewPair(&types.NullEvent{})
	ep.File = fdFile

	el.freezePairForEmission(ep)

	emitted, ok := ep.File.(*file.FdFile)
	if !ok {
		t.Fatalf("expected emitted file to be *file.FdFile, got %T", ep.File)
	}
	if emitted == fdFile {
		t.Fatalf("expected emitted fd file to be detached copy")
	}
	if emitted.Flags() != file.Flags(syscall.O_RDONLY) {
		t.Fatalf("expected copied flags %v, got %v", syscall.O_RDONLY, emitted.Flags())
	}

	fdFile.SetFlags(syscall.O_WRONLY)
	if emitted.Flags() != file.Flags(syscall.O_RDONLY) {
		t.Fatalf("expected emitted copy flags unchanged after source mutation")
	}
}

// Tests a simple enter/exit pair of tracepoints.
func makeOpenEventTestData1(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitOpenEvent(t, defaulTime, defaultPid, defaultTid)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}

		filenameA := ep.FileName()
		filenameB := types.StringValue(enterEv.Filename[:])
		if filenameA != filenameB {
			t.Errorf("Expected file name '%v' but got '%v'", filenameB, filenameA)
		}
		comm := types.StringValue(enterEv.Comm[:])
		if ep.Comm != comm {
			t.Errorf("Expected comm name '%v' but got '%v'", comm, ep.Comm)
		}
	})

	return td
}

// Tests skipping of incomplete enter/exit tracepoints.
func makeOpenEventTestData2(t *testing.T) (td testData) {
	// Almost the same, but with duplicates
	td1 := makeOpenEventTestData1(t)
	td.rawTracepoints = append(td.rawTracepoints, td1.rawTracepoints[1]) // Will be ignored by the event loop
	td.rawTracepoints = append(td.rawTracepoints, td1.rawTracepoints[0]) // Will be used by the event loop
	td.rawTracepoints = append(td.rawTracepoints, td1.rawTracepoints[0]) // Will be ignored by the event loop
	td.rawTracepoints = append(td.rawTracepoints, td1.rawTracepoints[1]) // Will be used by the event loop
	td.rawTracepoints = append(td.rawTracepoints, td1.rawTracepoints[1]) // Will be ignored by the event loop
	td.validates = td1.validates

	return td
}

// Tests 2 parallel tracepoints but from different threads.
func makeOpenEventTestData3(t *testing.T) (td testData) {
	enterEv1, enterEvBytes1 := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	enterEv2, enterEvBytes2 := makeEnterOpenEvent(t, defaulTime+1, defaultPid, defaultTid+1)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes1)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes2)

	exitEv1, exitEvBytes1 := makeExitOpenEvent(t, defaulTime+2, defaultPid, defaultTid)
	exitEv2, exitEvBytes2 := makeExitOpenEvent(t, defaulTime+3, defaultPid, defaultTid+1)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes1)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes2)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv1.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv1, ep.EnterEv)
		}
		if !exitEv1.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv1, ep.ExitEv)
		}
	})
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv2, ep.EnterEv)
		}
		if !exitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv2, ep.ExitEv)
		}
	})

	return td
}

func makeOpenEventFailureTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	exitEv.Ret = -2
	exitEvBytes := eventBytes(t, &exitEv)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, _ *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Fatalf("Expected file to be set for failed open")
		}
		if got, want := ep.FileName(), types.StringValue(enterEv.Filename[:]); got != want {
			t.Errorf("Expected file name '%v' but got '%v'", want, got)
		}
		if got, want := ep.Comm, types.StringValue(enterEv.Comm[:]); got != want {
			t.Errorf("Expected comm '%v' but got '%v'", want, got)
		}
	})

	return td
}

// byteSerializable is any generated event type that can serialize itself into
// the wire format the event loop decodes.
type byteSerializable interface {
	Bytes() ([]byte, error)
}

// eventBytes serializes ev and fails the test if that does not work.
//
// The make*Event helpers return both the event and its bytes, but a test that
// customizes the event afterwards has to re-serialize it. Doing that inline as
// `b, _ = ev.Bytes()` swallowed the serialization error and left the helper's
// original slice as a dead store, so a test whose event no longer serializes
// would have fed the event loop the *unmodified* bytes and still passed.
func eventBytes(t *testing.T, ev byteSerializable) []byte {
	t.Helper()
	b, err := ev.Bytes()
	if err != nil {
		t.Fatalf("serialize %T: %v", ev, err)
	}
	return b
}

func makeEnterOpenEvent(t *testing.T, time uint64, pid, tid uint32) (types.OpenEvent, []byte) {
	ev := types.OpenEvent{
		EventType:     types.ENTER_OPEN_EVENT,
		TraceId:       types.SYS_ENTER_OPENAT,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		Dirfd:         defaultDirfd,
		SchemaVersion: types.OPEN_EVENT_SCHEMA_VERSION,
		Flags:         syscall.O_RDWR,
		Filename:      [types.MAX_FILENAME_LENGTH]byte{},
		Comm:          [types.MAX_PROGNAME_LENGTH]byte{},
	}
	copy(ev.Filename[:], "testfile.txt")
	copy(ev.Comm[:], "testcomm")

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

func makeExitOpenEvent(t *testing.T, time uint64, pid, tid uint32) (types.RetEvent, []byte) {
	ev := types.RetEvent{
		EventType: types.EXIT_OPEN_EVENT,
		TraceId:   types.SYS_EXIT_OPENAT,
		Time:      time,
		Ret:       42,
		Pid:       pid,
		Tid:       tid,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Helper functions for FdEvent
func makeEnterFdEvent(t *testing.T, time uint64, pid, tid uint32, fd int32, traceId types.TraceId) (types.FdEvent, []byte) {
	ev := types.FdEvent{
		EventType:     types.ENTER_FD_EVENT,
		TraceId:       traceId,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		Fd:            fd,
		SchemaVersion: types.FD_EVENT_SCHEMA_VERSION,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

func makeExitFdEvent(t *testing.T, time uint64, pid, tid uint32, fd int32, traceId types.TraceId) (types.FdEvent, []byte) {
	ev := types.FdEvent{
		EventType:     types.EXIT_FD_EVENT,
		TraceId:       traceId,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		Fd:            fd,
		SchemaVersion: types.FD_EVENT_SCHEMA_VERSION,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

func makeEnterMmapEvent(t *testing.T, time uint64, pid, tid uint32, fd int32, length, flags uint64) (types.MmapEvent, []byte) {
	t.Helper()
	ev := types.MmapEvent{
		EventType: types.ENTER_MMAP_EVENT,
		TraceId:   types.SYS_ENTER_MMAP,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
		Length:    length,
		Flags:     flags,
		Fd:        fd,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return ev, bytes
}

func makeEnterMemEvent(t *testing.T, time uint64, pid, tid uint32, traceID types.TraceId, length, flags uint64) (types.MemEvent, []byte) {
	t.Helper()
	ev := types.MemEvent{
		EventType: types.ENTER_MEM_EVENT,
		TraceId:   traceID,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
		Length:    length,
		Flags:     flags,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return ev, bytes
}

// makeEnterTwoFdEvent builds an enter two_fd_event and its wire bytes. For
// close_range the three fields carry (first, last, flags).
func makeEnterTwoFdEvent(t *testing.T, time uint64, pid, tid uint32, fdA, fdB int32, extra uint64, traceId types.TraceId) (types.TwoFdEvent, []byte) {
	ev := types.TwoFdEvent{
		EventType:     types.ENTER_TWO_FD_EVENT,
		TraceId:       traceId,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		FdA:           fdA,
		FdB:           fdB,
		Extra:         extra,
		OldnameStatus: types.PATH_READ_NULL,
		NewnameStatus: types.PATH_READ_NULL,
		SchemaVersion: types.TWO_FD_EVENT_SCHEMA_VERSION,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Helper function to create exit RetEvent
func makeExitRetEvent(t *testing.T, time uint64, pid, tid uint32, traceId types.TraceId, ret int64) (types.RetEvent, []byte) {
	ev := types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   traceId,
		Time:      time,
		Ret:       ret,
		Pid:       pid,
		Tid:       tid,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// makeExitCloseEvent builds the exit event for a close syscall. close's exit
// tracepoint is generated as a ret_event (UNCLASSIFIED) — see
// handle_sys_exit_close in generated_tracepoints.c — so the wire bytes carry an
// EXIT_RET_EVENT whose Ret is the close return value (0 on success, -errno on
// failure), NOT an fd_event. Tests must feed this so the userspace exit handler
// sees the same event type it gets at runtime; in particular applyFdCloseState
// can distinguish EBADF from errors that still release the descriptor.
func makeExitCloseEvent(t *testing.T, time uint64, pid, tid uint32, ret int64) (types.RetEvent, []byte) {
	return makeExitRetEvent(t, time, pid, tid, types.SYS_EXIT_CLOSE, ret)
}

// Test data functions for FdEvent syscalls
func makeReadEventTestData(t *testing.T) (td testData) {
	fd := int32(42) // Assume file descriptor 42
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	retBytes := int64(128)
	retEvent := types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_READ,
		Time:      defaulTime + 100,
		Ret:       retBytes,
		Pid:       defaultPid,
		Tid:       defaultTid,
		RetType:   types.READ_CLASSIFIED,
	}
	retEventBytes, err := retEvent.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, retEventBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !retEvent.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", retEvent, ep.ExitEv)
		}
		retEv, ok := ep.ExitEv.(*types.RetEvent)
		if !ok {
			t.Fatalf("Expected exit event to be *types.RetEvent")
		}
		if retEv.Ret != retBytes {
			t.Errorf("Expected ret bytes %d but got %d", retBytes, retEv.Ret)
		}
		if ep.Bytes != uint64(retBytes) {
			t.Errorf("Expected bytes %d but got %d", retBytes, ep.Bytes)
		}
	})

	return td
}

func makeWriteEventTestData(t *testing.T) (td testData) {
	fd := int32(43)
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	retBytes := int64(256)
	retEvent := types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_WRITE,
		Time:      defaulTime + 100,
		Ret:       retBytes,
		Pid:       defaultPid,
		Tid:       defaultTid,
		RetType:   types.WRITE_CLASSIFIED,
	}
	retEventBytes, err := retEvent.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, retEventBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !retEvent.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", retEvent, ep.ExitEv)
		}
		retEv, ok := ep.ExitEv.(*types.RetEvent)
		if !ok {
			t.Fatalf("Expected exit event to be *types.RetEvent")
		}
		if retEv.Ret != retBytes {
			t.Errorf("Expected ret bytes %d but got %d", retBytes, retEv.Ret)
		}
		if ep.Bytes != uint64(retBytes) {
			t.Errorf("Expected bytes %d but got %d", retBytes, ep.Bytes)
		}
	})

	return td
}

func makeCloseEventTestData(t *testing.T) (td testData) {
	fd := int32(44)
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitCloseEvent(t, defaulTime+100, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
	})

	return td
}

func makeCloseRangeEventTestData(t *testing.T) (td testData) {
	fd1 := int32(41)
	fd2 := int32(42)
	fd3 := int32(43)
	filename1 := "close_range_1.txt"
	filename2 := "close_range_2.txt"
	filename3 := "close_range_3.txt"

	openEnterEv1, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv1.Filename[:], filename1)
	openEnterBytes1 := eventBytes(t, &openEnterEv1)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes1)

	openExitEv1, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv1.Ret = int64(fd1)
	openExitBytes1 := eventBytes(t, &openExitEv1)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes1)

	openEnterEv2, _ := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid)
	copy(openEnterEv2.Filename[:], filename2)
	openEnterBytes2 := eventBytes(t, &openEnterEv2)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes2)

	openExitEv2, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, defaultTid)
	openExitEv2.Ret = int64(fd2)
	openExitBytes2 := eventBytes(t, &openExitEv2)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes2)

	openEnterEv3, _ := makeEnterOpenEvent(t, defaulTime+400, defaultPid, defaultTid)
	copy(openEnterEv3.Filename[:], filename3)
	openEnterBytes3 := eventBytes(t, &openEnterEv3)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes3)

	openExitEv3, _ := makeExitOpenEvent(t, defaulTime+500, defaultPid, defaultTid)
	openExitEv3.Ret = int64(fd3)
	openExitBytes3 := eventBytes(t, &openExitEv3)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes3)

	// close_range(fd2, fd3, 0): closes the inclusive window [fd2, fd3], leaving fd1 tracked.
	enterCloseRange, enterCloseRangeBytes := makeEnterTwoFdEvent(t, defaulTime+600, defaultPid, defaultTid, fd2, fd3, 0, types.SYS_ENTER_CLOSE_RANGE)
	td.rawTracepoints = append(td.rawTracepoints, enterCloseRangeBytes)

	exitCloseRange, exitCloseRangeBytes := makeExitRetEvent(t, defaulTime+700, defaultPid, defaultTid, types.SYS_EXIT_CLOSE_RANGE, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitCloseRangeBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv1.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv1, ep.EnterEv)
		}
		if !openExitEv1.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv1, ep.ExitEv)
		}
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv2, ep.EnterEv)
		}
		if !openExitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv2, ep.ExitEv)
		}
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv3.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv3, ep.EnterEv)
		}
		if !openExitEv3.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv3, ep.ExitEv)
		}
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterCloseRange.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterCloseRange, ep.EnterEv)
		}
		if !exitCloseRange.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitCloseRange, ep.ExitEv)
		}
		// close_range's fd is the first fd in the range (fd2); its path must resolve
		if ep.File == nil {
			t.Errorf("Expected file to be set for close_range event")
		} else if ep.File.Name() != filename2 {
			t.Errorf("Expected file name '%v' but got '%v'", filename2, ep.File.Name())
		}

		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
		verifyFdNotTracked(t, el, defaultPid, fd2)
		verifyFdNotTracked(t, el, defaultPid, fd3)
	})

	return td
}

func makeCloseRangeFailureTestData(t *testing.T) (td testData) {
	fd1 := int32(41)
	fd2 := int32(42)
	filename1 := "close_range_fail_1.txt"
	filename2 := "close_range_fail_2.txt"

	openEnterEv1, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv1.Filename[:], filename1)
	openEnterBytes1 := eventBytes(t, &openEnterEv1)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes1)

	openExitEv1, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv1.Ret = int64(fd1)
	openExitBytes1 := eventBytes(t, &openExitEv1)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes1)

	openEnterEv2, _ := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid)
	copy(openEnterEv2.Filename[:], filename2)
	openEnterBytes2 := eventBytes(t, &openEnterEv2)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes2)

	openExitEv2, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, defaultTid)
	openExitEv2.Ret = int64(fd2)
	openExitBytes2 := eventBytes(t, &openExitEv2)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes2)

	// close_range(fd1, fd2, 0) that fails (ret=-1): no fds should be evicted.
	enterCloseRange, enterCloseRangeBytes := makeEnterTwoFdEvent(t, defaulTime+400, defaultPid, defaultTid, fd1, fd2, 0, types.SYS_ENTER_CLOSE_RANGE)
	td.rawTracepoints = append(td.rawTracepoints, enterCloseRangeBytes)

	exitCloseRange, exitCloseRangeBytes := makeExitRetEvent(t, defaulTime+500, defaultPid, defaultTid, types.SYS_EXIT_CLOSE_RANGE, -1)
	td.rawTracepoints = append(td.rawTracepoints, exitCloseRangeBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv1.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv1, ep.EnterEv)
		}
		if !openExitEv1.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv1, ep.ExitEv)
		}
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv2, ep.EnterEv)
		}
		if !openExitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv2, ep.ExitEv)
		}
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterCloseRange.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterCloseRange, ep.EnterEv)
		}
		if !exitCloseRange.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitCloseRange, ep.ExitEv)
		}

		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
		verifyFileDescriptor(t, el, defaultPid, fd2, filename2)
	})

	return td
}

// makeCloseFailureTestData opens a file, then issues a close that fails with
// EBADF. That is the one close error that means no descriptor was released, so
// the fd->path mapping must survive.
func makeCloseFailureTestData(t *testing.T) (td testData) {
	fd := int32(48)
	filename := "close_fail.txt"

	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	// close(fd) that fails with EBADF: the fd must remain tracked.
	closeEnterEv, closeEnterBytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid, fd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes)

	closeExitEv, closeExitBytes := makeExitCloseEvent(t, defaulTime+300, defaultPid, defaultTid, -int64(syscall.EBADF))
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !closeEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", closeEnterEv, ep.EnterEv)
		}
		if !closeExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", closeExitEv, ep.ExitEv)
		}
		// Failed close leaves the mapping intact.
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	return td
}

func makeFsyncEventTestData(t *testing.T) (td testData) {
	fd := int32(45)
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_FSYNC)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitFdEvent(t, defaulTime+100, defaultPid, defaultTid, fd, types.SYS_EXIT_FSYNC)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
	})

	return td
}

func makeSyncFileRangeEventTestData(t *testing.T) (td testData) {
	fd := int32(47)
	filename := "sync_file_range_test.txt"

	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes, err := openEnterEv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes, err := openExitEv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid, fd, types.SYS_ENTER_SYNC_FILE_RANGE)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_SYNC_FILE_RANGE, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv, ep.EnterEv)
		}
		if !openExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv, ep.ExitEv)
		}
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
		if ep.File == nil {
			t.Fatalf("Expected file metadata for sync_file_range event")
		}
		if ep.File.Name() != filename {
			t.Errorf("Expected sync_file_range file name '%s' but got '%s'", filename, ep.File.Name())
		}
	})

	return td
}

// makeSyncFileRangeFailureTestData locks in the EBADF failure path of
// sync_file_range(2): the enter fd_event must still pair with an exit
// ret_event carrying the negative errno. ior classifies sync_file_range as a
// plain fd_event (fd from args[0], no byte range / flags captured) with an
// UNCLASSIFIED ret. When the fd was never observed via an open-family syscall,
// the eventloop attaches a synthetic placeholder FdFile for the bogus fd
// (unknown name, O_NONE flags) rather than dropping the file metadata, so the
// failed call is still reported as a complete enter/exit pair.
func makeSyncFileRangeFailureTestData(t *testing.T) (td testData) {
	fd := int32(99999) // bogus fd, as in the sync-file-range-ebadf scenario

	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_SYNC_FILE_RANGE)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	// EBADF is errno 9; the kernel reports it to the exit tracepoint as -9.
	const ebadf = -9
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_SYNC_FILE_RANGE, ebadf)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		// The exit ret_event must carry the negative EBADF errno unchanged.
		retEv, ok := ep.ExitEv.(*types.RetEvent)
		if !ok {
			t.Fatalf("Expected exit *types.RetEvent for failed sync_file_range, got %T", ep.ExitEv)
		}
		if retEv.Ret != ebadf {
			t.Errorf("Expected ret %d (EBADF) but got %d", ebadf, retEv.Ret)
		}
		// The bogus fd was never opened, so the eventloop synthesizes a
		// placeholder FdFile carrying the same fd and O_NONE flags.
		if ep.File == nil {
			t.Fatalf("Expected synthetic file metadata for failed sync_file_range")
		}
		if ep.File.FD() != fd {
			t.Errorf("Expected synthetic file fd %d but got %d", fd, ep.File.FD())
		}
		if flags := ep.File.Flags().String(); flags != "O_NONE" {
			t.Errorf("Expected synthetic file flags 'O_NONE' but got '%s'", flags)
		}
	})

	return td
}

func makePidfdGetfdEventTestData(t *testing.T) (td testData) {
	pid := uint32(os.Getpid())
	tid := uint32(os.Getpid())

	dir := t.TempDir()
	path := filepath.Join(dir, "pidfd-getfd-source.txt")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("open source file: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })

	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, pid, tid, 9999, types.SYS_ENTER_PIDFD_GETFD)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, pid, tid, types.SYS_EXIT_PIDFD_GETFD, int64(fd))
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Fatalf("Expected pidfd_getfd to attach returned file")
		}
		if got, want := ep.File.Name(), path; got != want {
			t.Errorf("Expected transferred file '%v' but got '%v'", want, got)
		}
		// The name came from a procfs read taken after the syscall, so it is
		// not stored in the fd table (task er2); the number resolves lazily.
		if _, ok := el.fdState().files[fdKey(pid, int32(fd))]; ok {
			t.Errorf("Expected transferred fd %d to stay out of the fd table", fd)
		}
	})

	return td
}

func makePidfdGetfdFailureTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, 9999, types.SYS_ENTER_PIDFD_GETFD)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_PIDFD_GETFD, -1)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if _, ok := el.fdState().files[fdKey(defaultPid, 9999)]; ok {
			t.Errorf("Expected no tracked fd for failed pidfd_getfd")
		}
	})

	return td
}

func makeCopyFileRangeEventTestData(t *testing.T) (td testData) {
	srcFd := int32(49)
	dstFd := int32(50)
	srcName := "copy_file_range_src.txt"
	dstName := "copy_file_range_dst.txt"
	copiedBytes := int64(21)

	srcOpenEnter, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(srcOpenEnter.Filename[:], srcName)
	srcOpenEnterBytes, err := srcOpenEnter.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, srcOpenEnterBytes)

	srcOpenExit, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	srcOpenExit.Ret = int64(srcFd)
	srcOpenExitBytes, err := srcOpenExit.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, srcOpenExitBytes)

	dstOpenEnter, _ := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid)
	copy(dstOpenEnter.Filename[:], dstName)
	dstOpenEnterBytes, err := dstOpenEnter.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, dstOpenEnterBytes)

	dstOpenExit, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, defaultTid)
	dstOpenExit.Ret = int64(dstFd)
	dstOpenExitBytes, err := dstOpenExit.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, dstOpenExitBytes)

	copyEnter, copyEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, srcFd, types.SYS_ENTER_COPY_FILE_RANGE)
	td.rawTracepoints = append(td.rawTracepoints, copyEnterBytes)

	copyExit := types.RetEvent{
		EventType: types.EXIT_RET_EVENT,
		TraceId:   types.SYS_EXIT_COPY_FILE_RANGE,
		Time:      defaulTime + 500,
		Ret:       copiedBytes,
		Pid:       defaultPid,
		Tid:       defaultTid,
		RetType:   types.TRANSFER_CLASSIFIED,
	}
	copyExitBytes, err := copyExit.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, copyExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !srcOpenEnter.Equals(ep.EnterEv) || !srcOpenExit.Equals(ep.ExitEv) {
			t.Errorf("unexpected src open event pair: %v", ep)
		}
		verifyFileDescriptor(t, el, defaultPid, srcFd, srcName)
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !dstOpenEnter.Equals(ep.EnterEv) || !dstOpenExit.Equals(ep.ExitEv) {
			t.Errorf("unexpected dst open event pair: %v", ep)
		}
		verifyFileDescriptor(t, el, defaultPid, dstFd, dstName)
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !copyEnter.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", copyEnter, ep.EnterEv)
		}
		if !copyExit.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", copyExit, ep.ExitEv)
		}
		if ep.File == nil {
			t.Fatalf("Expected copy_file_range event to carry source file metadata")
		}
		if ep.File.Name() != srcName {
			t.Errorf("Expected source file '%s' but got '%s'", srcName, ep.File.Name())
		}
		if ep.Bytes != uint64(copiedBytes) {
			t.Errorf("Expected copied bytes %d but got %d", copiedBytes, ep.Bytes)
		}
	})

	return td
}

func makeMmapEventTestData(t *testing.T) (td testData) {
	fd := int32(48)
	filename := "mmap_test.txt"

	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes, err := openEnterEv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes, err := openExitEv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	const mappingLength = uint64(4096)
	enterEv, enterEvBytes := makeEnterMmapEvent(t, defaulTime+200, defaultPid, defaultTid, fd, mappingLength, syscall.MAP_SHARED)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	const fakeMappedAddr = int64(0x70000000)
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_MMAP, fakeMappedAddr)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv, ep.EnterEv)
		}
		if !openExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv, ep.ExitEv)
		}
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Fatalf("Expected file metadata for mmap event")
		}
		if ep.File.Name() != filename {
			t.Errorf("Expected mmap file name '%s' but got '%s'", filename, ep.File.Name())
		}
		if ep.AddressSpaceBytes != mappingLength {
			t.Errorf("Expected mmap address-space bytes %d but got %d", mappingLength, ep.AddressSpaceBytes)
		}
	})

	return td
}

func makeMsyncEventTestData(t *testing.T) (td testData) {
	const syncLength = uint64(8192)
	enterEv, enterEvBytes := makeEnterMemEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_MSYNC, syncLength, syscall.MS_SYNC)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_MSYNC, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File != nil {
			t.Errorf("Expected msync event to not carry file metadata, got %v", ep.File)
		}
		// msync only flushes an existing range, so it adds nothing to the
		// address-space metric (mmap/munmap/mremap/brk do).
		if ep.AddressSpaceBytes != 0 {
			t.Errorf("Expected msync address-space bytes 0 but got %d", ep.AddressSpaceBytes)
		}
	})

	return td
}

func makeFtruncateEventTestData(t *testing.T) (td testData) {
	fd := int32(46)
	enterEv, enterEvBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_FTRUNCATE)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitFdEvent(t, defaulTime+100, defaultPid, defaultTid, fd, types.SYS_EXIT_FTRUNCATE)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
	})

	return td
}

// Helper functions for PathEvent
func makeEnterPathEvent(t *testing.T, time uint64, pid, tid uint32, pathname string, traceId types.TraceId) (types.PathEvent, []byte) {
	ev := types.PathEvent{
		EventType:     types.ENTER_PATH_EVENT,
		TraceId:       traceId,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		Dirfd:         defaultDirfd,
		SchemaVersion: types.PATH_EVENT_SCHEMA_VERSION,
		Pathname:      [types.MAX_FILENAME_LENGTH]byte{},
	}
	copy(ev.Pathname[:], pathname)

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Helper functions for NameEvent
func makeEnterNameEvent(t *testing.T, time uint64, pid, tid uint32, oldname, newname string, traceId types.TraceId) (types.NameEvent, []byte) {
	ev := types.NameEvent{
		EventType:     types.ENTER_NAME_EVENT,
		TraceId:       traceId,
		Time:          time,
		Pid:           pid,
		Tid:           tid,
		Olddirfd:      defaultDirfd,
		Newdirfd:      defaultDirfd,
		SchemaVersion: types.NAME_EVENT_SCHEMA_VERSION,
		Oldname:       [types.MAX_FILENAME_LENGTH]byte{},
		Newname:       [types.MAX_FILENAME_LENGTH]byte{},
	}
	copy(ev.Oldname[:], oldname)
	copy(ev.Newname[:], newname)

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Helper functions for NullEvent
func makeEnterNullEvent(t *testing.T, time uint64, pid, tid uint32, traceId types.TraceId) (types.NullEvent, []byte) {
	ev := types.NullEvent{
		EventType: types.ENTER_NULL_EVENT,
		TraceId:   traceId,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

func makeExitNullEvent(t *testing.T, time uint64, pid, tid uint32, traceId types.TraceId) (types.NullEvent, []byte) {
	ev := types.NullEvent{
		EventType: types.EXIT_NULL_EVENT,
		TraceId:   traceId,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Helper functions for Dup3Event
func makeEnterDup3Event(t *testing.T, time uint64, pid, tid uint32, fd int32, flags int32) (types.Dup3Event, []byte) {
	ev := types.Dup3Event{
		EventType: types.ENTER_DUP3_EVENT,
		TraceId:   types.SYS_ENTER_DUP3,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
		Fd:        fd,
		Flags:     flags,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

func makeEnterFcntlEvent(t *testing.T, time uint64, pid, tid uint32, fd uint32, cmd uint32, arg uint64) (types.FcntlEvent, []byte) {
	ev := types.FcntlEvent{
		EventType: types.ENTER_FCNTL_EVENT,
		TraceId:   types.SYS_ENTER_FCNTL,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
		Fd:        fd,
		Cmd:       cmd,
		Arg:       arg,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// makeEnterIoUringEvent builds the fcntl_event record io_uring_enter,
// io_uring_register and io_uring_setup are captured as: fd, plus the enter
// flags / register opcode / setup flags word in Cmd.
func makeEnterIoUringEvent(t *testing.T, time uint64, pid, tid uint32, traceID types.TraceId, fd, cmd uint32) (types.FcntlEvent, []byte) {
	ev := types.FcntlEvent{
		EventType: types.ENTER_FCNTL_EVENT,
		TraceId:   traceID,
		Time:      time,
		Pid:       pid,
		Tid:       tid,
		Fd:        fd,
		Cmd:       cmd,
	}

	bytes, err := ev.Bytes()
	if err != nil {
		t.Error(err)
	}
	return ev, bytes
}

// Test data functions for PathEvent syscalls
func makeMkdirEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/testdir"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_MKDIR)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_MKDIR, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		filenameA := types.StringValue(enterEv.Pathname[:])
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != filenameA {
			t.Errorf("Expected file name '%v' but got '%v'", filenameA, ep.File.Name())
		}
	})

	return td
}

func makeUnlinkEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/testfile.txt"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_UNLINK)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_UNLINK, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		filenameA := types.StringValue(enterEv.Pathname[:])
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != filenameA {
			t.Errorf("Expected file name '%v' but got '%v'", filenameA, ep.File.Name())
		}
	})

	return td
}

func makeCreatEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/newfile.txt"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_CREAT)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_CREAT, 47) // fd = 47
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		// creat(pathname, mode) == open(pathname, O_CREAT|O_WRONLY|O_TRUNC,
		// mode): on success the returned fd must be registered in fdState and
		// mapped to the path, exactly like open/openat. Lock in both the
		// fd->path mapping and the synthesized open flags.
		if ep.File == nil {
			t.Fatalf("Expected file to be set for successful creat")
		}
		verifyFileDescriptor(t, el, defaultPid, 47, pathname)
		fdFile, ok := el.fdState().files[fdKey(defaultPid, 47)].(*file.FdFile)
		if !ok {
			t.Fatalf("Expected creat fd 47 to be an *file.FdFile")
		}
		wantFlags := file.Flags(syscall.O_CREAT | syscall.O_WRONLY | syscall.O_TRUNC)
		if fdFile.Flags() != wantFlags {
			t.Errorf("creat fd flags = %v, want %v", fdFile.Flags(), wantFlags)
		}
	})

	return td
}

// makeFailedCreatEventTestData locks in that a failed creat (return -1) does
// NOT register an fd but still keeps the pathname so error scenarios stay
// observable — mirroring handleOpenExit's failed-open branch.
func makeFailedCreatEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/cannot-create.txt"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_CREAT)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_CREAT, -1) // EACCES etc.
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		// No fd was returned, so nothing must be registered. -1 is not a valid
		// fd key; assert the path-only file carries the name instead.
		verifyFdNotTracked(t, el, defaultPid, -1)
		if ep.File == nil {
			t.Fatalf("Expected path file to be set for failed creat")
		}
		if ep.File.Name() != pathname {
			t.Errorf("failed creat path = %q, want %q", ep.File.Name(), pathname)
		}
	})

	return td
}

func makeStatEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/existingfile.txt"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_NEWSTAT)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_NEWSTAT, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		filenameA := types.StringValue(enterEv.Pathname[:])
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != filenameA {
			t.Errorf("Expected file name '%v' but got '%v'", filenameA, ep.File.Name())
		}
	})

	return td
}

func makeAccessEventTestData(t *testing.T) (td testData) {
	pathname := "/tmp/checkfile.txt"
	enterEv, enterEvBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_ACCESS)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_ACCESS, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		filenameA := types.StringValue(enterEv.Pathname[:])
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != filenameA {
			t.Errorf("Expected file name '%v' but got '%v'", filenameA, ep.File.Name())
		}
	})

	return td
}

// Test data functions for NameEvent syscalls
func makeRenameEventTestData(t *testing.T) (td testData) {
	oldname := "/tmp/oldfile.txt"
	newname := "/tmp/newfile.txt"
	enterEv, enterEvBytes := makeEnterNameEvent(t, defaulTime, defaultPid, defaultTid, oldname, newname, types.SYS_ENTER_RENAME)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_RENAME, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != newname {
			t.Errorf("Expected file name '%v' but got '%v'", newname, ep.File.Name())
		}
	})

	return td
}

func makeLinkEventTestData(t *testing.T) (td testData) {
	oldname := "/tmp/original.txt"
	newname := "/tmp/hardlink.txt"
	enterEv, enterEvBytes := makeEnterNameEvent(t, defaulTime, defaultPid, defaultTid, oldname, newname, types.SYS_ENTER_LINK)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_LINK, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != newname {
			t.Errorf("Expected file name '%v' but got '%v'", newname, ep.File.Name())
		}
	})

	return td
}

func makeSymlinkEventTestData(t *testing.T) (td testData) {
	oldname := "/tmp/target.txt"
	newname := "/tmp/symlink.txt"
	enterEv, enterEvBytes := makeEnterNameEvent(t, defaulTime, defaultPid, defaultTid, oldname, newname, types.SYS_ENTER_SYMLINK)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_SYMLINK, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != newname {
			t.Errorf("Expected file name '%v' but got '%v'", newname, ep.File.Name())
		}
	})

	return td
}

// Test data functions for NullEvent syscalls
func makeSyncEventTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterNullEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_SYNC)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitNullEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_SYNC)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
	})

	return td
}

// makeGetcwdEventTestData feeds a getcwd pair the way the kernel emits it:
// the enter, the path read from the output buffer after the successful return
// (an OPEN_NAME_FIXUP_EVENT reserved before the exit record), then the exit
// with ret = the copied byte count including the NUL. The captured path
// deliberately differs from this process's real cwd: the row must report what
// the kernel returned, not what /proc/<tid>/cwd says at processing time.
func makeGetcwdEventTestData(t *testing.T) (td testData) {
	pid := uint32(os.Getpid())
	tid := uint32(os.Getpid())
	const cwd = "/ior-getcwd-test/captured"

	enterEv, enterEvBytes := makeEnterNullEvent(t, defaulTime, pid, tid, types.SYS_ENTER_GETCWD)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)
	td.rawTracepoints = append(td.rawTracepoints, makeOpenNameFixupEvent(t, tid, types.SYS_ENTER_GETCWD, cwd))

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, pid, tid, types.SYS_EXIT_GETCWD, int64(len(cwd)+1))
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, _ *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Fatalf("Expected getcwd to attach a pathname")
		}
		if got := ep.File.Name(); got != cwd {
			t.Errorf("Expected cwd '%v' but got '%v'", cwd, got)
		}
	})

	return td
}

// makeGetcwdFailureEventTestData locks in that a failed getcwd (negative
// errno return) does NOT attach a cwd path. The kernel only captures the
// output buffer when ret > 0 (success returns the path length), and
// userspace re-checks ret, so on error there is nothing to attach.
func makeGetcwdFailureEventTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterNullEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_GETCWD)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	// ERANGE: buffer too small. Raw syscall reports it as a negative errno.
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_GETCWD, -int64(syscall.ERANGE))
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, _ *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File != nil {
			t.Errorf("Expected no cwd attached on getcwd failure, got '%v'", ep.File.Name())
		}
	})

	return td
}

func makeIoUringSetupEventTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterIoUringEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_IO_URING_SETUP, 0, 0)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	// io_uring_setup returns a file descriptor on success
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_IO_URING_SETUP, 48) // fd = 48
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected io_uring fd to be tracked")
		} else if got := ep.File.Flags(); got != file.Flags(syscall.O_RDWR|syscall.O_CLOEXEC) {
			t.Errorf("Expected io_uring fd flags %v, got %v", file.Flags(syscall.O_RDWR|syscall.O_CLOEXEC), got)
		}
		if _, ok := el.fdState().files[fdKey(defaultPid, 48)]; !ok {
			t.Errorf("Expected io_uring fd 48 to be tracked")
		}
	})

	return td
}

func makeIoUringSetupFailureTestData(t *testing.T) (td testData) {
	enterEv, enterEvBytes := makeEnterIoUringEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_IO_URING_SETUP, 0, 0)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	// io_uring_setup returns -1 on failure
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_IO_URING_SETUP, -1)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File != nil {
			t.Errorf("Expected io_uring_setup failure to have no file tracked")
		}
		if len(el.fdState().files) != 0 {
			t.Errorf("Expected no fds to be tracked after io_uring_setup failure")
		}
	})

	return td
}

func makeIoUringEnterEventTestData(t *testing.T) (td testData) {
	fd := int32(52)
	enterEv, enterEvBytes := makeEnterIoUringEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_IO_URING_ENTER, uint32(fd), 0)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_IO_URING_ENTER, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected io_uring_enter to have a file")
		}
		if _, ok := el.fdState().files[fdKey(defaultPid, fd)]; ok {
			t.Errorf("Expected io_uring_enter to not track fd %d", fd)
		}
	})

	return td
}

func makeIoUringRegisterEventTestData(t *testing.T) (td testData) {
	fd := int32(53)
	enterEv, enterEvBytes := makeEnterIoUringEvent(t, defaulTime, defaultPid, defaultTid, types.SYS_ENTER_IO_URING_REGISTER, uint32(fd), 0)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_IO_URING_REGISTER, 0)
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected io_uring_register to have a file")
		}
		if _, ok := el.fdState().files[fdKey(defaultPid, fd)]; ok {
			t.Errorf("Expected io_uring_register to not track fd %d", fd)
		}
	})

	return td
}

// Test data functions for Dup3Event syscalls
func makeDup3EventTestData(t *testing.T) (td testData) {
	oldFd := int32(49)
	enterEv, enterEvBytes := makeEnterDup3Event(t, defaulTime, defaultPid, defaultTid, oldFd, syscall.O_CLOEXEC)
	td.rawTracepoints = append(td.rawTracepoints, enterEvBytes)

	newFd := int32(50)
	exitEv, exitEvBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_DUP3, int64(newFd))
	td.rawTracepoints = append(td.rawTracepoints, exitEvBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !enterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", enterEv, ep.EnterEv)
		}
		if !exitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", exitEv, ep.ExitEv)
		}
	})

	return td
}

// Test for dup3 with O_CLOEXEC flag and file descriptor tracking
func makeDup3WithCloexecTestData(t *testing.T) (td testData) {
	origFd := int32(51)
	newFd := int32(52)
	filename := "dup3_cloexec_test.txt"

	// Step 1: Open file to get original fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(origFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
	})

	// Step 2: Dup3 with O_CLOEXEC flag
	_, dup3EnterBytes := makeEnterDup3Event(t, defaulTime+200, defaultPid, defaultTid, origFd, syscall.O_CLOEXEC)
	td.rawTracepoints = append(td.rawTracepoints, dup3EnterBytes)

	_, dup3ExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_DUP3, int64(newFd))
	td.rawTracepoints = append(td.rawTracepoints, dup3ExitBytes)

	// Validate dup3 created new fd with same file and O_CLOEXEC flag
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Both fds should be tracked
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
		verifyFileDescriptor(t, el, defaultPid, newFd, filename)

		// Verify the new fd has O_CLOEXEC flag
		if newFile, ok := el.fdState().files[fdKey(defaultPid, newFd)]; ok {
			fdFile, ok := newFile.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if !fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected new fd %d to have O_CLOEXEC flag set", newFd)
			}
		}
	})

	// Step 3: Read from new fd to verify it works
	_, readEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, newFd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readEnterBytes)

	_, readExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, newFd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected read to use file '%s'", filename)
		}
	})

	// Step 4: Close both fds
	_, closeOrigEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, origFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigEnterBytes)

	_, closeOrigExitBytes := makeExitCloseEvent(t, defaulTime+700, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, origFd)
		verifyFileDescriptor(t, el, defaultPid, newFd, filename) // newFd should still be tracked
	})

	_, closeNewEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, newFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeNewEnterBytes)

	_, closeNewExitBytes := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeNewExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, origFd)
		verifyFdNotTracked(t, el, defaultPid, newFd)
	})

	return td
}

// Test for dup2 syscall
func makeDup2TestData(t *testing.T) (td testData) {
	origFd := int32(53)
	targetFd := int32(54)
	filename := "dup2_test.txt"

	// Step 1: Open file to get original fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(origFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
	})

	// Step 2: Dup2 (uses FdEvent, not Dup3Event)
	_, dup2EnterBytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid, origFd, types.SYS_ENTER_DUP2)
	td.rawTracepoints = append(td.rawTracepoints, dup2EnterBytes)

	_, dup2ExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_DUP2, int64(targetFd))
	td.rawTracepoints = append(td.rawTracepoints, dup2ExitBytes)

	// Validate dup2 created new fd without O_CLOEXEC
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Both fds should be tracked
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
		verifyFileDescriptor(t, el, defaultPid, targetFd, filename)

		// Verify the new fd does NOT have O_CLOEXEC flag (unlike dup3)
		if newFile, ok := el.fdState().files[fdKey(defaultPid, targetFd)]; ok {
			fdFile, ok := newFile.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected dup2 target fd %d to NOT have O_CLOEXEC flag", targetFd)
			}
		}
	})

	// Step 3: Write to target fd to verify it works
	_, writeEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, targetFd, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeEnterBytes)

	_, writeExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, targetFd, types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected write to use file '%s'", filename)
		}
	})

	// Step 4: Close both fds
	_, closeOrigEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, origFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigEnterBytes)

	_, closeOrigExitBytes := makeExitCloseEvent(t, defaulTime+700, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, origFd)
		verifyFileDescriptor(t, el, defaultPid, targetFd, filename) // targetFd should still be tracked
	})

	_, closeTargetEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, targetFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeTargetEnterBytes)

	_, closeTargetExitBytes := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeTargetExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, origFd)
		verifyFdNotTracked(t, el, defaultPid, targetFd)
	})

	return td
}

// Helper functions for FD lifecycle tests. Both take the pid the descriptor
// belongs to: the fd table is keyed by (pid, fd), so an assertion that ignores
// the pid would pass even when the entry landed under the wrong process.
func verifyFileDescriptor(t *testing.T, el *eventLoop, pid uint32, fd int32, expectedFileName string) {
	if file, ok := el.fdState().files[fdKey(pid, fd)]; ok {
		if file.Name() != expectedFileName {
			t.Errorf("Expected pid %d fd %d to map to file '%s' but got '%s'", pid, fd, expectedFileName, file.Name())
		}
	} else {
		t.Errorf("Expected pid %d fd %d to be tracked but it wasn't found", pid, fd)
	}
}

func verifyFdNotTracked(t *testing.T, el *eventLoop, pid uint32, fd int32) {
	if _, ok := el.fdState().files[fdKey(pid, fd)]; ok {
		t.Errorf("Expected pid %d fd %d to not be tracked but it was found", pid, fd)
	}
}

func verifyProcFdCached(t *testing.T, el *eventLoop, pid uint32, fd int32) {
	if _, ok := el.fdState().cachedProcFdFile(fd, pid); !ok {
		t.Errorf("Expected proc fd cache to contain pid=%d fd=%d", pid, fd)
	}
}

func verifyProcFdNotCached(t *testing.T, el *eventLoop, pid uint32, fd int32) {
	if _, ok := el.fdState().cachedProcFdFile(fd, pid); ok {
		t.Errorf("Expected proc fd cache to not contain pid=%d fd=%d", pid, fd)
	}
}

// Helper functions for edge case tests
func verifyEnterEventPending(t *testing.T, el *eventLoop, tid uint32) {
	if _, ok := el.pairs.enters[tid]; !ok {
		t.Errorf("Expected enter event for tid %d to be pending but it wasn't found", tid)
	}
}

func verifyCommName(t *testing.T, el *eventLoop, tid uint32, expectedComm string) {
	if entry, ok := el.commState().comms[tid]; !ok {
		t.Errorf("Expected comm name for tid %d but it wasn't found", tid)
	} else if entry.comm != expectedComm {
		t.Errorf("Expected comm name '%s' for tid %d but got '%s'", expectedComm, tid, entry.comm)
	}
}

// Test fcntl F_SETFL flag modification
func makeFcntlSetFlagsTestData(t *testing.T) (td testData) {
	fd := uint32(60)
	filename := "fcntl_setfl_test.txt"

	// Step 1: Open file to get fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, int32(fd), filename)
	})

	// // Step 2: Call fcntl F_SETFL to add O_NONBLOCK and O_APPEND flags
	const newFlags = syscall.O_NONBLOCK | syscall.O_APPEND
	fcntlEnterEv, fcntlEnterBytes := makeEnterFcntlEvent(t, defaulTime+200, defaultPid, defaultTid, fd, syscall.F_SETFL, uint64(newFlags))
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes)

	fcntlExitEv, fcntlExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes)

	// Validate fcntl updated the flags
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv, ep.EnterEv)
		}
		if !fcntlExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv, ep.ExitEv)
		}

		// Validate against the emitted pair snapshot; tracker state can advance
		// as later raw events are processed concurrently by the decoder goroutine.
		fdFile, ok := ep.File.(*file.FdFile)
		if !ok {
			t.Errorf("Expected file to be FdFile type")
		} else {
			// Check that O_NONBLOCK and O_APPEND were set.
			if !fdFile.Flags().Is(syscall.O_NONBLOCK) {
				t.Errorf("Expected fd %d to have O_NONBLOCK flag set", fd)
			}
			if !fdFile.Flags().Is(syscall.O_APPEND) {
				t.Errorf("Expected fd %d to have O_APPEND flag set", fd)
			}
		}
	})

	// Step 3: Call fcntl F_SETFL again to test flag changes (remove O_NONBLOCK, keep O_APPEND)
	const modifiedFlags = syscall.O_APPEND | syscall.O_DIRECT
	fcntlEnterEv2, fcntlEnterBytes2 := makeEnterFcntlEvent(t, defaulTime+400, defaultPid, defaultTid, fd, syscall.F_SETFL, uint64(modifiedFlags))
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes2)

	fcntlExitEv2, fcntlExitBytes2 := makeExitRetEvent(t, defaulTime+500, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes2)

	// Validate second fcntl updated the flags correctly
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv2, ep.EnterEv)
		}
		if !fcntlExitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv2, ep.ExitEv)
		}

		fdFile, ok := ep.File.(*file.FdFile)
		if !ok {
			t.Errorf("Expected file to be FdFile type")
		} else {
			// O_NONBLOCK should be removed, O_APPEND should remain, O_DIRECT should be added.
			if fdFile.Flags().Is(syscall.O_NONBLOCK) {
				t.Errorf("Expected fd %d to NOT have O_NONBLOCK flag", fd)
			}
			if !fdFile.Flags().Is(syscall.O_APPEND) {
				t.Errorf("Expected fd %d to have O_APPEND flag set", fd)
			}
			if !fdFile.Flags().Is(syscall.O_DIRECT) {
				t.Errorf("Expected fd %d to have O_DIRECT flag set", fd)
			}
		}
	})

	// Step 4: Close the fd
	_, closeEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, int32(fd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes)

	_, closeExitBytes := makeExitCloseEvent(t, defaulTime+700, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(fd))
	})

	return td
}

// Test fcntl F_DUPFD file descriptor duplication
func makeFcntlDupfdTestData(t *testing.T) (td testData) {
	origFd := uint32(61)
	newFd := uint32(62)
	filename := "fcntl_dupfd_test.txt"

	// Step 1: Open file to get original fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(origFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, int32(origFd), filename)
	})

	// Step 2: Call fcntl F_DUPFD to duplicate the file descriptor
	fcntlEnterEv, fcntlEnterBytes := makeEnterFcntlEvent(t, defaulTime+200, defaultPid, defaultTid, origFd, syscall.F_DUPFD, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes)

	fcntlExitEv, fcntlExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, int64(newFd))
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes)

	// Validate fcntl duplicated the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv, ep.EnterEv)
		}
		if !fcntlExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv, ep.ExitEv)
		}

		// Both fds should be tracked and point to the same file
		verifyFileDescriptor(t, el, defaultPid, int32(origFd), filename)
		verifyFileDescriptor(t, el, defaultPid, int32(newFd), filename)

		// Verify the new fd does NOT have O_CLOEXEC flag (F_DUPFD doesn't set it)
		if f, ok := el.fdState().files[fdKey(defaultPid, int32(newFd))]; ok {
			fdFile, ok := f.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected new fd %d to NOT have O_CLOEXEC flag", newFd)
			}
		}
	})

	// Step 3: Read from the new fd to verify it works
	_, readEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, int32(newFd), types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readEnterBytes)

	_, readExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, int32(newFd), types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected read from new fd to use file '%s'", filename)
		}
	})

	// Step 4: Close original fd and verify new fd still works
	_, closeOrigEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, int32(origFd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigEnterBytes)

	_, closeOrigExitBytes := makeExitCloseEvent(t, defaulTime+700, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(origFd))
		verifyFileDescriptor(t, el, defaultPid, int32(newFd), filename) // newFd should still be tracked
	})

	// Step 5: Write to new fd to verify it still works after original was closed
	_, writeEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, int32(newFd), types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeEnterBytes)

	_, writeExitBytes := makeExitFdEvent(t, defaulTime+900, defaultPid, defaultTid, int32(newFd), types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected write to new fd to use file '%s'", filename)
		}
	})

	// Step 6: Close the new fd
	_, closeNewEnterBytes := makeEnterFdEvent(t, defaulTime+1000, defaultPid, defaultTid, int32(newFd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeNewEnterBytes)

	_, closeNewExitBytes := makeExitCloseEvent(t, defaulTime+1100, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeNewExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(origFd))
		verifyFdNotTracked(t, el, defaultPid, int32(newFd))
	})

	return td
}

// Test fcntl F_DUPFD_CLOEXEC with O_CLOEXEC flag
func makeFcntlDupfdCloexecTestData(t *testing.T) (td testData) {
	origFd := uint32(63)
	newFd := uint32(64)
	filename := "fcntl_dupfd_cloexec_test.txt"

	// Step 1: Open file to get original fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(origFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, int32(origFd), filename)
		// Verify original fd doesn't have O_CLOEXEC
		if f, ok := el.fdState().files[fdKey(defaultPid, int32(origFd))]; ok {
			fdFile, ok := f.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected original fd %d to NOT have O_CLOEXEC flag", origFd)
			}
		}
	})

	// Step 2: Call fcntl F_DUPFD_CLOEXEC to duplicate with O_CLOEXEC
	fcntlEnterEv, fcntlEnterBytes := makeEnterFcntlEvent(t, defaulTime+200, defaultPid, defaultTid, origFd, syscall.F_DUPFD_CLOEXEC, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes)

	fcntlExitEv, fcntlExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, int64(newFd))
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes)

	// Validate fcntl duplicated the fd with O_CLOEXEC
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv, ep.EnterEv)
		}
		if !fcntlExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv, ep.ExitEv)
		}

		// Both fds should be tracked and point to the same file
		verifyFileDescriptor(t, el, defaultPid, int32(origFd), filename)
		verifyFileDescriptor(t, el, defaultPid, int32(newFd), filename)

		// Verify the new fd has O_CLOEXEC flag
		if f, ok := el.fdState().files[fdKey(defaultPid, int32(newFd))]; ok {
			fdFile, ok := f.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if !fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected new fd %d to have O_CLOEXEC flag set", newFd)
			}
		}

		// Verify original fd still doesn't have O_CLOEXEC
		if f, ok := el.fdState().files[fdKey(defaultPid, int32(origFd))]; ok {
			fdFile, ok := f.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if fdFile.Flags().Is(syscall.O_CLOEXEC) {
				t.Errorf("Expected original fd %d to NOT have O_CLOEXEC flag", origFd)
			}
		}
	})

	// Step 3: Perform operations on both fds to verify they work independently
	_, readOrigEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, int32(origFd), types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readOrigEnterBytes)

	_, readOrigExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, int32(origFd), types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readOrigExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected read from original fd to use file '%s'", filename)
		}
	})

	_, readNewEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, int32(newFd), types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readNewEnterBytes)

	_, readNewExitBytes := makeExitFdEvent(t, defaulTime+700, defaultPid, defaultTid, int32(newFd), types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readNewExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil || ep.File.Name() != filename {
			t.Errorf("Expected read from new fd to use file '%s'", filename)
		}
	})

	// Step 4: Close both fds
	_, closeOrigEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, int32(origFd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigEnterBytes)

	_, closeOrigExitBytes := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(origFd))
		verifyFileDescriptor(t, el, defaultPid, int32(newFd), filename) // newFd should still be tracked
	})

	_, closeNewEnterBytes := makeEnterFdEvent(t, defaulTime+1000, defaultPid, defaultTid, int32(newFd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeNewEnterBytes)

	_, closeNewExitBytes := makeExitCloseEvent(t, defaulTime+1100, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeNewExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(origFd))
		verifyFdNotTracked(t, el, defaultPid, int32(newFd))
	})

	return td
}

// Test fcntl error handling (ret=-1)
func makeFcntlErrorTestData(t *testing.T) (td testData) {
	fd := uint32(65)
	filename := "fcntl_error_test.txt"

	// Step 1: Open file to get fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, int32(fd), filename)
	})

	// Step 2: Call fcntl with invalid command that will fail
	fcntlEnterEv, fcntlEnterBytes := makeEnterFcntlEvent(t, defaulTime+200, defaultPid, defaultTid, fd, 999999, 0) // Invalid cmd
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes)

	fcntlExitEv, fcntlExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, -1) // Error return
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes)

	// Validate fcntl error didn't change anything
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv, ep.EnterEv)
		}
		if !fcntlExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv, ep.ExitEv)
		}

		// File descriptor should still be tracked unchanged
		verifyFileDescriptor(t, el, defaultPid, int32(fd), filename)
	})

	// Step 3: Call fcntl F_SETFL with error
	fcntlEnterEv2, fcntlEnterBytes2 := makeEnterFcntlEvent(t, defaulTime+400, defaultPid, defaultTid, fd, syscall.F_SETFL, uint64(syscall.O_NONBLOCK))
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes2)

	fcntlExitEv2, fcntlExitBytes2 := makeExitRetEvent(t, defaulTime+500, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, -9) // Realistic kernel errno return
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes2)

	// Validate F_SETFL error didn't change flags
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv2, ep.EnterEv)
		}
		if !fcntlExitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv2, ep.ExitEv)
		}

		// Verify flags were NOT updated due to error
		if f, ok := el.fdState().files[fdKey(defaultPid, int32(fd))]; ok {
			fdFile, ok := f.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			} else if fdFile.Flags().Is(syscall.O_NONBLOCK) {
				t.Errorf("Expected fd %d to NOT have O_NONBLOCK flag after error", fd)
			}
		}
	})

	// Step 4: Call fcntl F_DUPFD with error
	fcntlEnterEv3, fcntlEnterBytes3 := makeEnterFcntlEvent(t, defaulTime+600, defaultPid, defaultTid, fd, syscall.F_DUPFD, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes3)

	fcntlExitEv3, fcntlExitBytes3 := makeExitRetEvent(t, defaulTime+700, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, -1) // Error return
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes3)

	// Validate F_DUPFD error didn't create new fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv3.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv3, ep.EnterEv)
		}
		if !fcntlExitEv3.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv3, ep.ExitEv)
		}

		// Only original fd should be tracked
		if len(el.fdState().files) != 1 {
			t.Errorf("Expected only 1 fd to be tracked, got %d", len(el.fdState().files))
		}
		verifyFileDescriptor(t, el, defaultPid, int32(fd), filename)
	})

	// Step 5: Close the fd
	_, closeEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, int32(fd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes)

	_, closeExitBytes := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(fd))
	})

	return td
}

// Test fcntl with invalid file descriptors
func makeFcntlInvalidFdTestData(t *testing.T) (td testData) {
	invalidFd := uint32(999) // Non-existent fd

	// Step 1: Call fcntl F_SETFL on invalid fd
	fcntlEnterEv, fcntlEnterBytes := makeEnterFcntlEvent(t, defaulTime, defaultPid, defaultTid, invalidFd, syscall.F_SETFL, uint64(syscall.O_NONBLOCK))
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes)

	fcntlExitEv, fcntlExitBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, -1) // Error return
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes)

	// Validate fcntl on invalid fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv, ep.EnterEv)
		}
		if !fcntlExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv, ep.ExitEv)
		}

		// Verify the file is created as a placeholder FdFile
		if ep.File == nil {
			t.Errorf("Expected file to be created for invalid fd")
		} else {
			_, ok := ep.File.(*file.FdFile)
			if !ok {
				t.Errorf("Expected file to be FdFile type")
			}
			// FdFile struct has private fd field, so we can't check it directly
		}
	})

	// Step 2: Open a real file
	realFd := uint32(66)
	filename := "fcntl_invalid_test.txt"

	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, defaultTid)
	openExitEv.Ret = int64(realFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, int32(realFd), filename)
	})

	// Step 3: Close the real fd
	_, closeEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, int32(realFd), types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes)

	_, closeExitBytes := makeExitCloseEvent(t, defaulTime+500, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, int32(realFd))
	})

	// Step 4: Call fcntl on the closed fd (should fail)
	fcntlEnterEv2, fcntlEnterBytes2 := makeEnterFcntlEvent(t, defaulTime+600, defaultPid, defaultTid, realFd, syscall.F_DUPFD, 0)
	td.rawTracepoints = append(td.rawTracepoints, fcntlEnterBytes2)

	fcntlExitEv2, fcntlExitBytes2 := makeExitRetEvent(t, defaulTime+700, defaultPid, defaultTid, types.SYS_EXIT_FCNTL, -1) // Error return
	td.rawTracepoints = append(td.rawTracepoints, fcntlExitBytes2)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !fcntlEnterEv2.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlEnterEv2, ep.EnterEv)
		}
		if !fcntlExitEv2.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", fcntlExitEv2, ep.ExitEv)
		}

		// The closed fd should not be tracked and no new fd should be created
		verifyFdNotTracked(t, el, defaultPid, int32(realFd))
	})

	return td
}

// makeEnterOpenByHandleAtEvent builds an open_by_handle_at enter for tests
// whose subject is not the handle: it opens defaultTestHandle, the handle
// makeNameToHandleAtRecords callers take in these tests.
func makeEnterOpenByHandleAtEvent(t *testing.T, time uint64, pid, tid uint32, flags int32) (types.OpenByHandleAtEvent, []byte) {
	return makeEnterOpenByHandleEvent(t, time, pid, tid, flags, defaultTestHandle)
}

func makeNameToHandleAtTestData(t *testing.T) (td testData) {
	pathname := "/tmp/handle_test.txt"
	fd := int32(70)

	// Step 1: name_to_handle_at syscall, returning defaultTestHandle
	td.rawTracepoints = append(td.rawTracepoints,
		makeNameToHandleAtRecords(t, defaulTime, defaultPid, defaultTid, pathname, defaultTestHandle)...)

	// Step 2: open_by_handle_at syscall
	_, enterOpenBytes := makeEnterOpenByHandleAtEvent(t, defaulTime+200, defaultPid, defaultTid, syscall.O_RDWR)
	td.rawTracepoints = append(td.rawTracepoints, enterOpenBytes)

	exitOpenEv, exitOpenBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_OPEN_BY_HANDLE_AT, int64(fd))
	td.rawTracepoints = append(td.rawTracepoints, exitOpenBytes)

	// Validate that the two syscalls are correlated and result in a single open event
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.EnterEv.GetTraceId() != types.SYS_ENTER_OPEN_BY_HANDLE_AT {
			t.Errorf("Expected enter event to be SYS_ENTER_OPEN_BY_HANDLE_AT, but got %v", ep.EnterEv.GetTraceId())
		}
		if !exitOpenEv.Equals(ep.ExitEv) {
			t.Errorf("Expected exit event '%v' but got '%v'", exitOpenEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() != pathname {
			t.Errorf("Expected file name '%v' but got '%v'", pathname, ep.File.Name())
		}

		// Verify that the fd is now tracked
		verifyFileDescriptor(t, el, defaultPid, fd, pathname)

		// The name stays filed under the handle (a handle can be opened
		// again), and nothing stays parked for the thread.
		if name, ok := el.handleState().lookup(defaultTestHandle.key(), defaultPid+1); !ok || name != pathname {
			t.Errorf("Expected the handle to stay named %q, got %q (known=%v)", pathname, name, ok)
		}
		if _, ok := el.handleState().taken[defaultTid]; ok {
			t.Errorf("Expected no handle to stay parked for tid %d", defaultTid)
		}
	})

	return td
}

func makeNameToHandleAtFailureTestData(t *testing.T) (td testData) {
	pathname := "/tmp/handle_failure.txt"

	// A failed name_to_handle_at returns no handle, so BPF emits no handle
	// record between its enter and exit.
	_, enterNameBytes := makeEnterPathEvent(t, defaulTime, defaultPid, defaultTid, pathname, types.SYS_ENTER_NAME_TO_HANDLE_AT)
	td.rawTracepoints = append(td.rawTracepoints, enterNameBytes)

	_, exitNameBytes := makeExitRetEvent(t, defaulTime+100, defaultPid, defaultTid, types.SYS_EXIT_NAME_TO_HANDLE_AT, -1)
	td.rawTracepoints = append(td.rawTracepoints, exitNameBytes)

	fd := int32(71)
	_, enterOpenBytes := makeEnterOpenByHandleAtEvent(t, defaulTime+200, defaultPid, defaultTid, syscall.O_RDWR)
	td.rawTracepoints = append(td.rawTracepoints, enterOpenBytes)

	exitOpenEv, exitOpenBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_OPEN_BY_HANDLE_AT, int64(fd))
	td.rawTracepoints = append(td.rawTracepoints, exitOpenBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.EnterEv.GetTraceId() != types.SYS_ENTER_OPEN_BY_HANDLE_AT {
			t.Errorf("Expected enter event to be SYS_ENTER_OPEN_BY_HANDLE_AT, but got %v", ep.EnterEv.GetTraceId())
		}
		if !exitOpenEv.Equals(ep.ExitEv) {
			t.Errorf("Expected exit event '%v' but got '%v'", exitOpenEv, ep.ExitEv)
		}
		if ep.File == nil {
			t.Errorf("Expected file to be set")
		} else if ep.File.Name() == pathname {
			t.Errorf("Expected open_by_handle_at to not use failed name_to_handle_at path")
		}

		if len(el.handleState().names) != 0 || len(el.handleState().taken) != 0 {
			t.Errorf("Expected no handle name or parked handle after the failure")
		}
	})

	return td
}

// Test open→read→write→close lifecycle
func makeFdLifecycleTestData(t *testing.T) (td testData) {
	fd := int32(42)
	filename := "lifecycle_test.txt"

	// Step 1: Open file
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(fd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if !openEnterEv.Equals(ep.EnterEv) {
			t.Errorf("Expected '%v' but got '%v'", openEnterEv, ep.EnterEv)
		}
		if !openExitEv.Equals(ep.ExitEv) {
			t.Errorf("Expected '%v' but got '%v'", openExitEv, ep.ExitEv)
		}
		// Verify fd is now tracked
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	// Step 2: Read from fd
	_, readEnterBytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid, fd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readEnterBytes)

	_, readExitBytes := makeExitFdEvent(t, defaulTime+300, defaultPid, defaultTid, fd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readExitBytes)

	// Validate read has correct file
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for read operation")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
		// Verify fd is still tracked
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	// Step 3: Write to fd
	_, writeEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, fd, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeEnterBytes)

	_, writeExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, fd, types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeExitBytes)

	// Validate write has correct file
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for write operation")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
		// Verify fd is still tracked
		verifyFileDescriptor(t, el, defaultPid, fd, filename)
	})

	// Step 4: Close fd
	_, closeEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, fd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes)

	_, closeExitBytes := makeExitCloseEvent(t, defaulTime+700, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes)

	// Validate close removed the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for close operation")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
		// Verify fd is no longer tracked after close
		verifyFdNotTracked(t, el, defaultPid, fd)
	})

	return td
}

// Test dup/dup2 FD duplication
func makeFdDupTestData(t *testing.T) (td testData) {
	origFd := int32(42)
	dupFd := int32(43)
	filename := "dup_test.txt"

	// Step 1: Open file to get original fd
	openEnterEv, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv.Filename[:], filename)
	openEnterBytes := eventBytes(t, &openEnterEv)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes)

	openExitEv, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv.Ret = int64(origFd)
	openExitBytes := eventBytes(t, &openExitEv)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes)

	// Validate open created the fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
	})

	// Step 2: Dup the fd
	_, dupEnterBytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid, origFd, types.SYS_ENTER_DUP)
	td.rawTracepoints = append(td.rawTracepoints, dupEnterBytes)

	_, dupExitBytes := makeExitRetEvent(t, defaulTime+300, defaultPid, defaultTid, types.SYS_EXIT_DUP, int64(dupFd))
	td.rawTracepoints = append(td.rawTracepoints, dupExitBytes)

	// Validate dup created new fd pointing to same file
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Both fds should be tracked
		verifyFileDescriptor(t, el, defaultPid, origFd, filename)
		verifyFileDescriptor(t, el, defaultPid, dupFd, filename)
	})

	// Step 3: Read from original fd
	_, readOrigEnterBytes := makeEnterFdEvent(t, defaulTime+400, defaultPid, defaultTid, origFd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readOrigEnterBytes)

	_, readOrigExitBytes := makeExitFdEvent(t, defaulTime+500, defaultPid, defaultTid, origFd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readOrigExitBytes)

	// Validate read from original fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for read operation on original fd")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
	})

	// Step 4: Read from dup'd fd
	_, readDupEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, dupFd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readDupEnterBytes)

	_, readDupExitBytes := makeExitFdEvent(t, defaulTime+700, defaultPid, defaultTid, dupFd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readDupExitBytes)

	// Validate read from dup'd fd
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for read operation on dup'd fd")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
	})

	// Step 5: Close original fd
	_, closeOrigEnterBytes := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, origFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigEnterBytes)

	_, closeOrigExitBytes := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeOrigExitBytes)

	// Validate original fd is closed but dup'd fd still works
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Original fd should be untracked
		verifyFdNotTracked(t, el, defaultPid, origFd)
		// Dup'd fd should still be tracked
		verifyFileDescriptor(t, el, defaultPid, dupFd, filename)
	})

	// Step 6: Read from dup'd fd after original is closed
	_, readDup2EnterBytes := makeEnterFdEvent(t, defaulTime+1000, defaultPid, defaultTid, dupFd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readDup2EnterBytes)

	_, readDup2ExitBytes := makeExitFdEvent(t, defaulTime+1100, defaultPid, defaultTid, dupFd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readDup2ExitBytes)

	// Validate dup'd fd still works after original is closed
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for read operation on dup'd fd after original closed")
		} else if ep.File.Name() != filename {
			t.Errorf("Expected file name '%s' but got '%s'", filename, ep.File.Name())
		}
	})

	// Step 7: Close dup'd fd
	_, closeDupEnterBytes := makeEnterFdEvent(t, defaulTime+1200, defaultPid, defaultTid, dupFd, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeDupEnterBytes)

	_, closeDupExitBytes := makeExitCloseEvent(t, defaulTime+1300, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeDupExitBytes)

	// Validate both fds are now untracked
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFdNotTracked(t, el, defaultPid, origFd)
		verifyFdNotTracked(t, el, defaultPid, dupFd)
	})

	return td
}

// Test multiple files being tracked simultaneously
func makeMultipleFdsTestData(t *testing.T) (td testData) {
	fd1 := int32(42)
	fd2 := int32(43)
	fd3 := int32(44)
	filename1 := "multi_test1.txt"
	filename2 := "multi_test2.txt"
	filename3 := "multi_test3.txt"

	// Open 3 files in sequence
	// File 1
	openEnterEv1, _ := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	copy(openEnterEv1.Filename[:], filename1)
	openEnterBytes1 := eventBytes(t, &openEnterEv1)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes1)

	openExitEv1, _ := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	openExitEv1.Ret = int64(fd1)
	openExitBytes1 := eventBytes(t, &openExitEv1)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes1)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
	})

	// File 2
	openEnterEv2, _ := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid)
	copy(openEnterEv2.Filename[:], filename2)
	openEnterBytes2 := eventBytes(t, &openEnterEv2)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes2)

	openExitEv2, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, defaultTid)
	openExitEv2.Ret = int64(fd2)
	openExitBytes2 := eventBytes(t, &openExitEv2)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes2)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Verify both fd1 and fd2 are tracked
		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
		verifyFileDescriptor(t, el, defaultPid, fd2, filename2)
	})

	// File 3
	openEnterEv3, _ := makeEnterOpenEvent(t, defaulTime+400, defaultPid, defaultTid)
	copy(openEnterEv3.Filename[:], filename3)
	openEnterBytes3 := eventBytes(t, &openEnterEv3)
	td.rawTracepoints = append(td.rawTracepoints, openEnterBytes3)

	openExitEv3, _ := makeExitOpenEvent(t, defaulTime+500, defaultPid, defaultTid)
	openExitEv3.Ret = int64(fd3)
	openExitBytes3 := eventBytes(t, &openExitEv3)
	td.rawTracepoints = append(td.rawTracepoints, openExitBytes3)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// Verify all 3 fds are tracked
		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
		verifyFileDescriptor(t, el, defaultPid, fd2, filename2)
		verifyFileDescriptor(t, el, defaultPid, fd3, filename3)
	})

	// Read from fd2
	_, readEnterBytes := makeEnterFdEvent(t, defaulTime+600, defaultPid, defaultTid, fd2, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, readEnterBytes)

	_, readExitBytes := makeExitFdEvent(t, defaulTime+700, defaultPid, defaultTid, fd2, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, readExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for read operation on fd2")
		} else if ep.File.Name() != filename2 {
			t.Errorf("Expected file name '%s' but got '%s'", filename2, ep.File.Name())
		}
	})

	// Close files in different order: fd2, fd1, fd3
	// Close fd2
	_, closeEnterBytes2 := makeEnterFdEvent(t, defaulTime+800, defaultPid, defaultTid, fd2, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes2)

	_, closeExitBytes2 := makeExitCloseEvent(t, defaulTime+900, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes2)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// fd2 should be untracked, fd1 and fd3 still tracked
		verifyFileDescriptor(t, el, defaultPid, fd1, filename1)
		verifyFdNotTracked(t, el, defaultPid, fd2)
		verifyFileDescriptor(t, el, defaultPid, fd3, filename3)
	})

	// Close fd1
	_, closeEnterBytes1 := makeEnterFdEvent(t, defaulTime+1000, defaultPid, defaultTid, fd1, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes1)

	_, closeExitBytes1 := makeExitCloseEvent(t, defaulTime+1100, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes1)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// fd1 and fd2 should be untracked, fd3 still tracked
		verifyFdNotTracked(t, el, defaultPid, fd1)
		verifyFdNotTracked(t, el, defaultPid, fd2)
		verifyFileDescriptor(t, el, defaultPid, fd3, filename3)
	})

	// Write to fd3 (verify it still works)
	_, writeEnterBytes := makeEnterFdEvent(t, defaulTime+1200, defaultPid, defaultTid, fd3, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeEnterBytes)

	_, writeExitBytes := makeExitFdEvent(t, defaulTime+1300, defaultPid, defaultTid, fd3, types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, writeExitBytes)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.File == nil {
			t.Errorf("Expected file to be set for write operation on fd3")
		} else if ep.File.Name() != filename3 {
			t.Errorf("Expected file name '%s' but got '%s'", filename3, ep.File.Name())
		}
	})

	// Close fd3
	_, closeEnterBytes3 := makeEnterFdEvent(t, defaulTime+1400, defaultPid, defaultTid, fd3, types.SYS_ENTER_CLOSE)
	td.rawTracepoints = append(td.rawTracepoints, closeEnterBytes3)

	_, closeExitBytes3 := makeExitCloseEvent(t, defaulTime+1500, defaultPid, defaultTid, 0)
	td.rawTracepoints = append(td.rawTracepoints, closeExitBytes3)

	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		// All fds should be untracked
		verifyFdNotTracked(t, el, defaultPid, fd1)
		verifyFdNotTracked(t, el, defaultPid, fd2)
		verifyFdNotTracked(t, el, defaultPid, fd3)
	})

	return td
}

// Test exit event without corresponding enter event
func makeExitOnlyEventTestData(t *testing.T) (td testData) {
	// Test with FdEvent - send only exit event
	fd := int32(99)
	_, exitFdBytes := makeExitFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, exitFdBytes)

	// Test with RetEvent - send only exit event for open
	_, exitOpenBytes := makeExitOpenEvent(t, defaulTime+100, defaultPid, defaultTid)
	td.rawTracepoints = append(td.rawTracepoints, exitOpenBytes)

	// No validates - we expect no output
	// The test framework will verify no events are produced

	return td
}

// Test enter event without corresponding exit event
func makeEnterOnlyEventTestData(t *testing.T) (td testData) {
	// Test with OpenEvent - send only enter event
	_, enterOpenBytes := makeEnterOpenEvent(t, defaulTime, defaultPid, defaultTid)
	td.rawTracepoints = append(td.rawTracepoints, enterOpenBytes)

	// Test with FdEvent - send only enter event
	// Note: This event will not be stored in enterEvs unless comm filter is disabled
	// or the tid already has a comm name established
	_, enterFdBytes := makeEnterFdEvent(t, defaulTime+100, defaultPid, defaultTid+1, 50, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, enterFdBytes)

	// No output expected, but OpenEvent should remain in enterEvs map
	// FdEvent may not be stored due to comm filter requirements

	return td
}

// Test mismatched enter/exit trace IDs
func makeMismatchedPairEventTestData(t *testing.T) (td testData) {
	// Send enter for READ but exit for WRITE (mismatched)
	fd := int32(60)
	_, enterReadBytes := makeEnterFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, enterReadBytes)

	// Wrong exit type
	_, exitWriteBytes := makeExitFdEvent(t, defaulTime+100, defaultPid, defaultTid, fd, types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, exitWriteBytes)

	// No output expected due to mismatch

	// Send enter OPEN but exit with wrong trace ID
	_, enterOpenBytes := makeEnterOpenEvent(t, defaulTime+200, defaultPid, defaultTid+1)
	td.rawTracepoints = append(td.rawTracepoints, enterOpenBytes)

	// Create a malformed exit event with wrong trace ID
	exitEv := types.RetEvent{
		EventType: types.EXIT_OPEN_EVENT,
		TraceId:   types.SYS_EXIT_READ, // Wrong! Should be SYS_EXIT_OPENAT
		Time:      defaulTime + 300,
		Ret:       42,
		Pid:       defaultPid,
		Tid:       defaultTid + 1,
	}
	exitBytes, err := exitEv.Bytes()
	if err != nil {
		t.Error(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, exitBytes)

	// No output expected due to trace ID mismatch

	return td
}

// Test out-of-order events
func makeOutOfOrderEventTestData(t *testing.T) (td testData) {
	// Send exit before enter for same tid
	fd := int32(70)
	_, exitBytes := makeExitFdEvent(t, defaulTime, defaultPid, defaultTid, fd, types.SYS_EXIT_READ)
	td.rawTracepoints = append(td.rawTracepoints, exitBytes)

	_, enterBytes := makeEnterFdEvent(t, defaulTime+100, defaultPid, defaultTid, fd, types.SYS_ENTER_READ)
	td.rawTracepoints = append(td.rawTracepoints, enterBytes)

	// No output expected - exit came before enter

	// Send multiple enters before exit (only last should match)
	_, enter1Bytes := makeEnterFdEvent(t, defaulTime+200, defaultPid, defaultTid+1, fd, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, enter1Bytes)

	_, enter2Bytes := makeEnterFdEvent(t, defaulTime+300, defaultPid, defaultTid+1, fd, types.SYS_ENTER_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, enter2Bytes)

	_, exit2Bytes := makeExitFdEvent(t, defaulTime+400, defaultPid, defaultTid+1, fd, types.SYS_EXIT_WRITE)
	td.rawTracepoints = append(td.rawTracepoints, exit2Bytes)

	// Should get one output for the second enter/exit pair
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.EnterEv.GetTime() != defaulTime+300 {
			t.Errorf("Expected the second enter event to match, but got time %d", ep.EnterEv.GetTime())
		}
	})

	return td
}

// Test cross-thread event handling
func makeCrossThreadEventTestData(t *testing.T) (td testData) {
	tidA := uint32(100)
	tidB := uint32(200)

	// Send enter from thread A
	enterA := types.OpenEvent{
		EventType:     types.ENTER_OPEN_EVENT,
		TraceId:       types.SYS_ENTER_OPENAT,
		Time:          defaulTime,
		Pid:           defaultPid,
		Tid:           tidA,
		Dirfd:         defaultDirfd,
		SchemaVersion: types.OPEN_EVENT_SCHEMA_VERSION,
		Flags:         syscall.O_RDWR,
		Filename:      [types.MAX_FILENAME_LENGTH]byte{},
		Comm:          [types.MAX_PROGNAME_LENGTH]byte{},
	}
	copy(enterA.Filename[:], "fileA.txt")
	copy(enterA.Comm[:], "testcomm")
	enterABytes, err := enterA.Bytes()
	if err != nil {
		t.Error(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, enterABytes)

	// Send enter from thread B
	enterB := types.OpenEvent{
		EventType:     types.ENTER_OPEN_EVENT,
		TraceId:       types.SYS_ENTER_OPENAT,
		Time:          defaulTime + 100,
		Pid:           defaultPid,
		Tid:           tidB,
		Dirfd:         defaultDirfd,
		SchemaVersion: types.OPEN_EVENT_SCHEMA_VERSION,
		Flags:         syscall.O_RDWR,
		Filename:      [types.MAX_FILENAME_LENGTH]byte{},
		Comm:          [types.MAX_PROGNAME_LENGTH]byte{},
	}
	copy(enterB.Filename[:], "fileB.txt")
	copy(enterB.Comm[:], "testcomm")
	enterBBytes, err := enterB.Bytes()
	if err != nil {
		t.Error(err)
	}
	td.rawTracepoints = append(td.rawTracepoints, enterBBytes)

	// Send exit for thread B first
	exitB, _ := makeExitOpenEvent(t, defaulTime+200, defaultPid, tidB)
	exitB.Ret = 43
	exitBBytes := eventBytes(t, &exitB)
	td.rawTracepoints = append(td.rawTracepoints, exitBBytes)

	// Validate thread B event
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.EnterEv.GetTid() != tidB {
			t.Errorf("Expected event from thread B (tid %d) but got tid %d", tidB, ep.EnterEv.GetTid())
		}
		if ep.FileName() != "fileB.txt" {
			t.Errorf("Expected fileB.txt but got %s", ep.FileName())
		}
	})

	// Send exit for thread A
	exitA, _ := makeExitOpenEvent(t, defaulTime+300, defaultPid, tidA)
	exitA.Ret = 42
	exitABytes := eventBytes(t, &exitA)
	td.rawTracepoints = append(td.rawTracepoints, exitABytes)

	// Validate thread A event
	td.validates = append(td.validates, func(t *testing.T, el *eventLoop, ep *event.Pair) {
		if ep.EnterEv.GetTid() != tidA {
			t.Errorf("Expected event from thread A (tid %d) but got tid %d", tidA, ep.EnterEv.GetTid())
		}
		if ep.FileName() != "fileA.txt" {
			t.Errorf("Expected fileA.txt but got %s", ep.FileName())
		}
	})

	return td
}
