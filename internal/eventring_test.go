package internal

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// memRing is an event ring over plain memory together with the kernel's side
// of it: the tests reserve and commit records as bpf_ringbuf_reserve and
// bpf_ringbuf_submit do. Only the wait for records (the poll goroutine) is
// missing; the producer signals the ring ready itself.
type memRing struct {
	*eventRing
	consumer, producer uint64
}

// newMemRing returns an empty ring of size bytes whose positions start at
// start, so that a test can put the wrap where it wants it.
func newMemRing(size int, start uint64) *memRing {
	m := &memRing{consumer: start, producer: start}
	m.eventRing = newEventRing(&m.consumer, &m.producer, ringBytes(size))
	return m
}

// ringBytes returns a doubled ring data area of 2*size bytes, 8-byte aligned
// as the kernel's page mapping is (the atomic header loads need it).
func ringBytes(size int) []byte {
	words := make([]uint64, 2*size/8)
	return unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 2*size)
}

// reserve adds a record in the given state (header flag bits) and returns its
// position; false when the ring is full, which the kernel counts as a drop.
func (m *memRing) reserve(payload []byte, state uint32) (uint64, bool) {
	size := uint64(len(m.data) / 2)
	pos := atomic.LoadUint64(&m.producer)
	span := uint64(len(payload)+ringbufHdrSize+7) &^ 7
	if pos+span-atomic.LoadUint64(&m.consumer) > size {
		return 0, false
	}
	for i, b := range payload {
		at := (pos + ringbufHdrSize + uint64(i)) % size
		m.data[at], m.data[at+size] = b, b
	}
	m.setHeader(pos, uint32(len(payload))|state)
	atomic.StoreUint64(&m.producer, pos+span)
	return pos, true
}

func (m *memRing) setHeader(pos uint64, hdr uint32) {
	size := uint64(len(m.data) / 2)
	for _, off := range []uint64{pos % size, pos%size + size} { // the area is mapped twice
		atomic.StoreUint32((*uint32)(unsafe.Pointer(&m.data[off])), hdr)
	}
}

func (m *memRing) mustAdd(t *testing.T, payload []byte, state uint32) uint64 {
	t.Helper()
	pos, ok := m.reserve(payload, state)
	if !ok {
		t.Fatal("the test ring is full")
	}
	return pos
}

func requireNext(t *testing.T, r *memRing, want []byte) {
	t.Helper()
	got, ok := r.next()
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("next = %q, %v; want %q", got, ok, want)
	}
}

func requireNothingNext(t *testing.T, r *memRing) {
	t.Helper()
	if got, ok := r.next(); ok {
		t.Fatalf("next = %q, want no record", got)
	}
}

func TestEventRingReturnsCommittedRecordsInOrder(t *testing.T) {
	r := newMemRing(4096, 0)
	requireNothingNext(t, r)
	r.mustAdd(t, []byte("one"), 0)
	r.mustAdd(t, []byte("space only"), ringbufDiscardBit)
	r.mustAdd(t, []byte("a longer second record"), 0)
	requireNext(t, r, []byte("one"))
	requireNext(t, r, []byte("a longer second record"))
	requireNothingNext(t, r)
	r.mustAdd(t, []byte("late"), 0)
	requireNext(t, r, []byte("late"))
}

// A record that is still being written holds back the ones behind it, as in
// libbpf: its length may be known, its contents are not.
func TestEventRingWaitsForABusyRecord(t *testing.T) {
	r := newMemRing(4096, 0)
	busy := r.mustAdd(t, []byte("busy"), ringbufBusyBit)
	r.mustAdd(t, []byte("behind"), 0)
	requireNothingNext(t, r)
	r.setHeader(busy, 4)
	requireNext(t, r, []byte("busy"))
	requireNext(t, r, []byte("behind"))
}

// Positions grow monotonically and the ring is addressed modulo its size; a
// record across the end is contiguous in the doubled mapping.
func TestEventRingFollowsTheWrap(t *testing.T) {
	const size = 4096
	r := newMemRing(size, 3*size-16)
	crossing := bytes.Repeat([]byte("wrap"), 12)
	r.mustAdd(t, crossing, 0)
	r.mustAdd(t, []byte("after"), 0)
	requireNext(t, r, crossing)
	requireNext(t, r, []byte("after"))
	requireNothingNext(t, r)
}

// The kernel may overwrite what the consumer position has passed, so a record
// that next returned must not be behind it while the caller still reads it,
// also at the moment the withheld space is given back.
func TestEventRingKeepsTheReturnedRecordsSpace(t *testing.T) {
	r := newMemRing(1<<16, 0)
	payload := make([]byte, 56)
	for range 200 { // 12.8 KB: past ringReleaseBytes three times
		start := r.mustAdd(t, payload, 0)
		if _, ok := r.next(); !ok {
			t.Fatal("no record")
		}
		if published := atomic.LoadUint64(&r.consumer); published > start {
			t.Fatalf("consumer position %d is past the record at %d that was just returned", published, start)
		}
		if withheld := r.pos - atomic.LoadUint64(&r.consumer); withheld > ringReleaseBytes+64 {
			t.Fatalf("%d bytes withheld from the kernel, want at most about %d", withheld, ringReleaseBytes)
		}
	}
	if atomic.LoadUint64(&r.consumer) == 0 {
		t.Fatal("no space was given back without an empty ring")
	}
	r.awaitRecords()
	if got, want := atomic.LoadUint64(&r.consumer), r.produced(); got != want {
		t.Fatalf("consumer position %d after the ring was drained, want %d: the kernel sends no wakeup otherwise", got, want)
	}
}

// A small ring must not withhold a large part of itself.
func TestEventRingReleasesASmallRingSooner(t *testing.T) {
	r := newMemRing(4096, 0)
	if r.releaseEvery != 512 {
		t.Fatalf("a 4 KiB ring releases every %d bytes, want 512", r.releaseEvery)
	}
}

func TestEventRingCountsWithoutConsuming(t *testing.T) {
	r := newMemRing(4096, 4096-32)
	r.mustAdd(t, make([]byte, 40), 0)
	r.mustAdd(t, make([]byte, 13), 0)
	r.mustAdd(t, make([]byte, 40), ringbufDiscardBit)
	r.mustAdd(t, make([]byte, 8), 0)
	end := r.produced()
	r.mustAdd(t, make([]byte, 8), 0) // after the position asked for
	if got := r.countUpTo(end); got != 3 {
		t.Fatalf("counted %d records, want 3", got)
	}
	for range 3 {
		if _, ok := r.next(); !ok {
			t.Fatal("the count consumed records")
		}
	}
	if got := r.countUpTo(end); got != 0 {
		t.Fatalf("counted %d records behind the consumer, want 0", got)
	}
}

func TestEventRingCountEndsAtABusyRecord(t *testing.T) {
	r := newMemRing(4096, 0)
	r.mustAdd(t, []byte("a"), 0)
	r.mustAdd(t, []byte("b"), ringbufBusyBit)
	r.mustAdd(t, []byte("c"), 0)
	if got := r.countUpTo(r.produced()); got != 1 {
		t.Fatalf("counted %d records, want the one before the busy record", got)
	}
}

func TestEventRingWithoutARingIsNeverReady(t *testing.T) {
	var r *eventRing
	if r.readyC() != nil {
		t.Fatal("a nil ring has a channel to become ready")
	}
}

// startPolling gives a memory ring the real poll goroutine, over an eventfd
// that stands in for the ring's descriptor: writing to it makes it readable.
func (m *memRing) startPolling(t *testing.T) (ringFD int) {
	t.Helper()
	fds := [2]int{}
	for i := range fds {
		fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
		if err != nil {
			t.Fatal(err)
		}
		fds[i] = fd
	}
	m.ringFD, m.wakeFD, m.unmap = fds[0], fds[1], func() {}
	t.Cleanup(func() { _ = unix.Close(fds[0]) }) // Stop closes the other
	go m.poll()
	return fds[0]
}

func requireReadyWithin(t *testing.T, r *memRing, limit time.Duration) {
	t.Helper()
	select {
	case <-r.readyC():
	case <-time.After(limit):
		t.Fatalf("the ring did not become ready within %v", limit)
	}
}

func TestEventRingBecomesReadyWhenItsDescriptorDoes(t *testing.T) {
	r := newMemRing(4096, 0)
	fd := r.startPolling(t)
	defer r.Stop()
	r.awaitRecords()
	var one [8]byte
	binary.NativeEndian.PutUint64(one[:], 1)
	if _, err := unix.Write(fd, one[:]); err != nil {
		t.Fatal(err)
	}
	requireReadyWithin(t, r, 5*time.Second)
}

// Stop must end a wait at once, not after ringPollTimeout, and may be called
// again: closeTraceInfra and a failed setup can both reach it.
func TestEventRingStopEndsTheWaitAndIsIdempotent(t *testing.T) {
	r := newMemRing(4096, 0)
	r.startPolling(t)
	unmapped := 0
	r.unmap = func() { unmapped++ }
	r.awaitRecords()
	time.Sleep(10 * time.Millisecond) // let the poll goroutine block
	start := time.Now()
	r.Stop()
	r.Stop()
	if took := time.Since(start); took > ringPollTimeout/2 {
		t.Fatalf("Stop took %v: it waited for the poll to time out", took)
	}
	if unmapped != 1 {
		t.Fatalf("unmapped %d times, want once", unmapped)
	}
}

// libbpfgo's poller ended silently on a failed poll, and the trace went on
// without a single further event. The loop has to hear of it, once.
func TestEventRingReportsAFailedPoll(t *testing.T) {
	r := newMemRing(4096, 0)
	err := error(unix.EINVAL)
	r.pollFailed.Store(&err)
	el, pairs := newDrainHarness(t)
	el.ring = r.eventRing
	var warnings []string
	el.SetWarningCallback(func(msg string) { warnings = append(warnings, msg) })
	for range 2 {
		el.consumeReadyRing(t.Context(), pairs, nil)
	}
	if len(warnings) != 1 || !bytes.Contains([]byte(warnings[0]), []byte("no further events will be read")) {
		t.Fatalf("warnings = %q, want one about the failed poll", warnings)
	}
}
