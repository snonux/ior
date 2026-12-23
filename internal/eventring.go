package internal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	bpf "github.com/aquasecurity/libbpfgo"
	"golang.org/x/sys/unix"
)

// The consumer of the kernel's BPF ring buffer.
//
// The event loop reads the ring itself, in place: eventRing maps the pages
// libbpf would map and follows the same protocol (the kernel's
// Documentation/bpf/ringbuf.rst, libbpf's ringbuf_process_ring). A record is
// decoded where the kernel wrote it and its space given back afterwards.
//
// It replaces libbpfgo's poller (Module.InitRingBuf), which entered Go from C
// once per record and paid for a cgo callback, an allocation (C.GoBytes) and
// a channel send, whose lock the poller and the loop then fought over; the
// loop paid for the receive. Together that was about half of ior's CPU time
// under load, and the loop fell behind the kernel, which then dropped events.
//
// Nothing between the kernel and the decoder holds records any more, so a
// record is either decoded or still in the ring. That is all the stop has to
// tell apart (eventLoop.drainRingAtStop).
//
// The one thing the loop cannot do itself is wait: it also waits for its
// flush timer and its context. A second goroutine polls the ring's file
// descriptor when the loop asks for it (awaitRecords) and signals ready. It
// never touches the ring's data.

const (
	ringbufBusyBit    = 1 << 31 // reserved, not yet committed or discarded
	ringbufDiscardBit = 1 << 30 // committed as discarded: space, no record
	ringbufHdrSize    = 8
)

// ringPollTimeout bounds one wait for the ring to become readable. Neither a
// new record nor Stop has to wait for it, since both end the wait; it only
// limits how long a wakeup that got lost could go unnoticed.
const ringPollTimeout = 300 * time.Millisecond

// ringReleaseBytes is how much of the ring the loop consumes before it tells
// the kernel (release). The kernel reads the consumer position for every
// record it reserves, so publishing it per record would move that cache line
// between the loop's CPU and the traced tasks' for every record. The space
// withheld is a fraction of any ring worth using (the default has 16 MiB);
// a smaller ring gives back sooner (releaseEvery).
const ringReleaseBytes = 4096

// eventRing is a mapped BPF ring buffer. All methods but Stop belong to the
// one goroutine that consumes it.
type eventRing struct {
	consumerPos *uint64 // published consumer position, read by the kernel
	producerPos *uint64 // written by the kernel
	data        []byte  // the data area, mapped twice in a row so that no record wraps
	mask        uint64

	pos          uint64 // where the consumer is; ahead of *consumerPos by what is not published
	end          uint64 // the producer position as last read; the ring is read up to it
	published    uint64 // the value of *consumerPos
	releaseEvery uint64

	// ready has a value when the ring may hold records the loop has not
	// looked at: the poll goroutine saw some, or the loop stopped before it
	// had taken all (moreReady).
	ready chan struct{}
	// awaited asks the poll goroutine for one wait.
	awaited chan struct{}

	ringFD, wakeFD int // -1 without a kernel ring (tests)
	unmap          func()
	stopping       chan struct{}
	pollDone       chan struct{}
	stopOnce       sync.Once
	// pollFailed holds why the poll goroutine gave up, until the loop took it
	// (takePollError).
	pollFailed atomic.Pointer[error]
}

// openEventRing maps the module's event_map and starts waiting for its first
// records. Stop must be called before the module is closed, which closes the map's
// file descriptor.
func openEventRing(module *bpf.Module) (*eventRing, error) {
	eventMap, err := module.GetMap("event_map")
	if err != nil {
		return nil, fmt.Errorf("get event_map: %w", err)
	}
	if eventMap.Type() != bpf.MapTypeRingbuf {
		return nil, fmt.Errorf("event_map is %v, not a ring buffer", eventMap.Type())
	}
	size := int(eventMap.MaxEntries())
	if size <= 0 || size&(size-1) != 0 {
		return nil, fmt.Errorf("event_map size %d is not a power of two", size)
	}
	wakeFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("create the ring buffer wake descriptor: %w", err)
	}
	ring, err := mapEventRing(eventMap.FileDescriptor(), size)
	if err != nil {
		_ = unix.Close(wakeFD)
		return nil, err
	}
	ring.wakeFD = wakeFD
	go ring.poll()
	ring.awaitRecords()
	return ring, nil
}

// mapEventRing maps a ring buffer map with a data area of size bytes: the
// consumer page, the only one user space may write, and behind it the
// producer page followed by the data area twice.
func mapEventRing(fd, size int) (*eventRing, error) {
	page := os.Getpagesize()
	consumer, err := syscall.Mmap(fd, 0, page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("map the ring buffer consumer page: %w", err)
	}
	producer, err := syscall.Mmap(fd, int64(page), page+2*size, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		_ = syscall.Munmap(consumer)
		return nil, fmt.Errorf("map the ring buffer producer page and data: %w", err)
	}
	ring := newEventRing((*uint64)(unsafe.Pointer(&consumer[0])), (*uint64)(unsafe.Pointer(&producer[0])), producer[page:])
	ring.ringFD = fd
	ring.unmap = func() {
		_ = syscall.Munmap(consumer) // munmap of a mapping made here cannot fail
		_ = syscall.Munmap(producer)
	}
	return ring, nil
}

// newEventRing builds a ring over its two positions and its doubled data
// area, wherever they live: mapped from the kernel, or plain memory in tests.
func newEventRing(consumerPos, producerPos *uint64, data []byte) *eventRing {
	size := uint64(len(data) / 2)
	pos := atomic.LoadUint64(consumerPos)
	return &eventRing{
		consumerPos:  consumerPos,
		producerPos:  producerPos,
		data:         data,
		mask:         size - 1,
		pos:          pos,
		end:          pos,
		published:    pos,
		releaseEvery: min(ringReleaseBytes, size/8),
		ready:        make(chan struct{}, 1),
		awaited:      make(chan struct{}, 1),
		ringFD:       -1,
		wakeFD:       -1,
		stopping:     make(chan struct{}),
		pollDone:     make(chan struct{}),
	}
}

// readyC is the channel to select on for records. It is nil, and so never
// ready, without a ring.
func (r *eventRing) readyC() <-chan struct{} {
	if r == nil {
		return nil
	}
	return r.ready
}

// next returns the next committed record, or false when the ring is empty or
// its next record is still being written. The record is the ring's own memory:
// it is valid until the next call of next or release.
//
// Its space is given back by that next call, never before: the kernel may
// write over it from then on.
func (r *eventRing) next() ([]byte, bool) {
	if r.pos-r.published >= r.releaseEvery {
		r.release()
	}
	for {
		if r.pos >= r.end {
			if r.end = atomic.LoadUint64(r.producerPos); r.pos >= r.end {
				return nil, false
			}
		}
		record, span, state := r.at(r.pos)
		if state == ringRecordBusy {
			return nil, false
		}
		r.pos += span
		if state == ringRecordCommitted {
			return record, true
		}
	}
}

// release tells the kernel that everything next has returned so far may be
// overwritten.
func (r *eventRing) release() {
	if r.published != r.pos {
		atomic.StoreUint64(r.consumerPos, r.pos)
		r.published = r.pos
	}
}

type ringRecordState uint8

const (
	ringRecordCommitted ringRecordState = iota
	ringRecordDiscarded                 // space, no record
	ringRecordBusy                      // not committed yet; its span is unknown to the caller
)

// at reads the record whose header is at position pos, and the space it takes.
func (r *eventRing) at(pos uint64) (record []byte, span uint64, state ringRecordState) {
	off := pos & r.mask
	hdr := atomic.LoadUint32((*uint32)(unsafe.Pointer(&r.data[off])))
	if hdr&ringbufBusyBit != 0 {
		return nil, 0, ringRecordBusy
	}
	length := uint64(hdr &^ (ringbufBusyBit | ringbufDiscardBit))
	span = (length + ringbufHdrSize + 7) &^ 7
	if hdr&ringbufDiscardBit != 0 {
		return nil, span, ringRecordDiscarded
	}
	start := off + ringbufHdrSize
	return r.data[start : start+length : start+length], span, ringRecordCommitted
}

// countUpTo counts the committed records between the consumer and position
// end without consuming them. It walks them one by one, so it costs time in
// proportion to them (about 30 ms per million). A record that is still being
// written ends the walk and is not counted, like those behind it.
func (r *eventRing) countUpTo(end uint64) (records uint64) {
	for pos := r.pos; pos < end; {
		_, span, state := r.at(pos)
		if state == ringRecordBusy {
			break
		}
		if state == ringRecordCommitted {
			records++
		}
		pos += span
	}
	return records
}

// produced returns the producer position: every record the kernel reserved
// until now is before it.
func (r *eventRing) produced() uint64 {
	return atomic.LoadUint64(r.producerPos)
}

// moreReady makes readyC ready although the ring was not drained.
func (r *eventRing) moreReady() {
	select {
	case r.ready <- struct{}{}:
	default:
	}
}

// awaitRecords gives the consumed space back and has readyC become ready with
// the next record. Call it when next found nothing.
//
// The order matters: the kernel sends a wakeup only for a record that is
// committed exactly at the consumer position, so the position has to be
// published before anything waits for one. A record committed in between is
// not missed: polling the descriptor reports a ring whose producer is ahead
// of its consumer as readable, wakeup or not.
func (r *eventRing) awaitRecords() {
	r.release()
	select {
	case r.awaited <- struct{}{}:
	default:
	}
}

// poll is the goroutine that waits for records on the loop's behalf.
func (r *eventRing) poll() {
	defer close(r.pollDone)
	for {
		select {
		case <-r.stopping:
			return
		case <-r.awaited:
		}
		if err := r.waitReadable(); err != nil {
			r.pollFailed.Store(&err)
			r.moreReady() // so that the loop looks, and reports it
			return
		}
		r.moreReady()
	}
}

// takePollError returns, once, why nothing announces records any more: from
// then on the ring is not read until the stop.
func (r *eventRing) takePollError() error {
	if err := r.pollFailed.Swap(nil); err != nil {
		return *err
	}
	return nil
}

// waitReadable blocks until the ring is readable, Stop was called or
// ringPollTimeout has passed. The caller need not know which: the loop looks
// at the ring either way.
func (r *eventRing) waitReadable() error {
	fds := [2]unix.PollFd{
		{Fd: int32(r.ringFD), Events: unix.POLLIN},
		{Fd: int32(r.wakeFD), Events: unix.POLLIN},
	}
	_, err := unix.Poll(fds[:], int(ringPollTimeout/time.Millisecond))
	if err != nil && !errors.Is(err, unix.EINTR) {
		return fmt.Errorf("polling the ring buffer: %w", err)
	}
	return nil
}

// Stop ends the wait for records and unmaps the ring. The event loop must have
// returned: it reads the mapping. Stop may be called more than once.
func (r *eventRing) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopping)
		if r.wakeFD < 0 {
			return // plain memory, no poll goroutine
		}
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		// Cannot fail on a fresh eventfd; if it did, ringPollTimeout ends the wait.
		_, _ = unix.Write(r.wakeFD, one[:])
		<-r.pollDone
		_ = unix.Close(r.wakeFD)
		r.unmap()
	})
}
