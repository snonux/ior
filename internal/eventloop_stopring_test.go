package internal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"git.buetow.org/ior/internal/event"
)

// Tasks us2 and f23: every record the kernel produced before the stop is in
// exactly one end-of-run figure: decoded ("tracepoints") or left in the kernel
// ring buffer.

// filledRing returns a ring that holds the stream, committed.
func filledRing(t *testing.T, stream [][]byte) *memRing {
	t.Helper()
	r := newMemRing(1<<20, 0)
	for _, raw := range stream {
		r.mustAdd(t, raw, 0)
	}
	return r
}

// requireStopAccounting checks the figures and that they add up to the
// records produced.
func requireStopAccounting(t *testing.T, el *eventLoop, produced, decoded, left uint) {
	t.Helper()
	if el.numTracepoints != decoded || el.numLeftInKernelRing != left || el.numDiscardedAtStop != 0 {
		t.Fatalf("tracepoints %d, left in the ring %d, discarded %d; want %d, %d, 0",
			el.numTracepoints, el.numLeftInKernelRing, el.numDiscardedAtStop, decoded, left)
	}
	if sum := el.numTracepoints + el.numLeftInKernelRing; sum != produced {
		t.Fatalf("the figures add up to %d of the %d records produced", sum, produced)
	}
}

func TestStopDecodesTheWholeRing(t *testing.T) {
	const n = 500
	el, pairs := newDrainHarness(t)
	el.ring = filledRing(t, syncPairStream(t, 0, n)).eventRing
	var times []uint64
	el.SetPrintCallback(func(ep *event.Pair) {
		times = append(times, ep.EnterEv.GetTime())
		ep.Recycle()
	})
	var warnings []string
	el.SetWarningCallback(func(msg string) { warnings = append(warnings, msg) })

	el.drainAtStop(nil, pairs, nil)

	requireOrderedPairs(t, times, n)
	requireStopAccounting(t, el, 2*n, 2*n, 0)
	if len(warnings) != 0 || el.leftInKernelRingStatLine() != "" {
		t.Fatalf("a complete stop reported a loss: warnings %q", warnings)
	}
}

// The probes stay attached until run has returned, so the ring goes on
// filling during the drain. A drain that chased them would never end.
func TestStopDrainEndsAtTheProducerPositionOfTheStop(t *testing.T) {
	const n, late = 50, 40
	el, pairs := newDrainHarness(t)
	ring := filledRing(t, syncPairStream(t, 0, n))
	el.ring = ring.eventRing
	refilled := false
	el.SetPrintCallback(func(ep *event.Pair) {
		if !refilled {
			refilled = true
			for _, raw := range syncPairStream(t, n, late) {
				ring.mustAdd(t, raw, 0)
			}
		}
		ep.Recycle()
	})

	el.drainAtStop(nil, pairs, nil)

	requireStopAccounting(t, el, 2*n, 2*n, 0)
}

// A consumer so slow that the budget runs out leaves records in the ring. They
// are counted and reported, so that "ring buffer drops: 0" does not read as
// complete, and the stop returns near the budget.
func TestStopReportsRecordsLeftInTheKernelRing(t *testing.T) {
	const n = 400
	el, pairs := newDrainHarness(t)
	el.stopDrainBudget = 50 * time.Millisecond
	el.ring = filledRing(t, syncPairStream(t, 0, n)).eventRing
	el.SetPrintCallback(func(ep *event.Pair) {
		time.Sleep(10 * time.Millisecond) // 400 pairs would take 4s
		ep.Recycle()
	})
	var warnings []string
	el.SetWarningCallback(func(msg string) { warnings = append(warnings, msg) })

	start := time.Now()
	el.drainAtStop(nil, pairs, nil)

	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the stop took %v; it waited for the slow consumer", took)
	}
	if el.numTracepoints == 0 || el.numLeftInKernelRing == 0 {
		t.Fatalf("decoded %d, left %d; want a partial drain", el.numTracepoints, el.numLeftInKernelRing)
	}
	requireStopAccounting(t, el, 2*n, el.numTracepoints, 2*n-el.numTracepoints)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "still in the kernel ring buffer when the trace stopped") ||
		!strings.Contains(warnings[0], "ran out of time") {
		t.Fatalf("warnings = %q", warnings)
	}
	if line := el.leftInKernelRingStatLine(); !strings.Contains(line, "records left in the kernel ring buffer at stop: ") {
		t.Fatalf("the statistics do not report the records left: %q", line)
	}
}

// With the output already failed nothing is decoded: its rows have nowhere to
// go. Every record is left, and said to be.
func TestStopLeavesTheRingWhenTheOutputFailed(t *testing.T) {
	const n = 20
	el, pairs := newDrainHarness(t)
	el.outputErr = errors.New("broken pipe")
	el.ring = filledRing(t, syncPairStream(t, 0, n)).eventRing
	var warnings []string
	el.SetWarningCallback(func(msg string) { warnings = append(warnings, msg) })

	el.drainAtStop(nil, pairs, nil)

	requireStopAccounting(t, el, 2*n, 0, 2*n)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "output had already failed") {
		t.Fatalf("warnings = %q, want one naming the failed output", warnings)
	}
}

// A CPU is still writing a record at the stop and others have committed theirs
// behind it: the drain waits the moment it takes and decodes them all.
func TestStopWaitsForABusyRecord(t *testing.T) {
	const n = 20
	el, pairs := newDrainHarness(t)
	stream := syncPairStream(t, 0, n)
	ring := newMemRing(1<<20, 0)
	var busy uint64
	for i, raw := range stream {
		if i == 7 {
			busy = ring.mustAdd(t, raw, ringbufBusyBit)
			continue
		}
		ring.mustAdd(t, raw, 0)
	}
	el.ring = ring.eventRing
	commit := time.AfterFunc(2*time.Millisecond, func() { ring.setHeader(busy, uint32(len(stream[7]))) })
	defer commit.Stop()

	el.drainAtStop(nil, pairs, nil)

	requireStopAccounting(t, el, 2*n, 2*n, 0)
}

// A record that is never committed must not hold the stop.
func TestStopGivesUpOnARecordThatStaysBusy(t *testing.T) {
	const before = 6
	el, pairs := newDrainHarness(t)
	ring := filledRing(t, syncPairStream(t, 0, before))
	ring.mustAdd(t, make([]byte, 40), ringbufBusyBit)
	el.ring = ring.eventRing

	start := time.Now()
	el.drainAtStop(nil, pairs, nil)

	if took := time.Since(start); took < stopBusyBudget || took > stopBusyBudget+time.Second {
		t.Fatalf("the stop took %v, want about %v", took, stopBusyBudget)
	}
	requireStopAccounting(t, el, 2*before, 2*before, 0)
}

// TestRunAccountsForEveryRecordWhenStoppedMidStream stops the whole loop from
// inside the stream, as a target's exit does, with a producer that keeps the
// ring full. What it could not add is a drop of the kernel's; everything it
// added before the stop is decoded or left.
func TestRunAccountsForEveryRecordWhenStoppedMidStream(t *testing.T) {
	const pairsProduced, stopAfter = 2000, 300
	el := newEmitOrderEventLoop(t)
	ring := newMemRing(1<<14, 0)
	el.ring = ring.eventRing
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := syncPairStream(t, 0, pairsProduced)
	added := uint(0)
	refill := func() {
		for len(stream) > 0 {
			if _, ok := ring.reserve(stream[0], 0); !ok {
				return
			}
			stream = stream[1:]
			added++
		}
	}
	refill()
	ring.moreReady()
	emitted, addedAtStop := 0, uint(0)
	el.SetPrintCallback(func(ep *event.Pair) {
		if emitted++; emitted < stopAfter {
			refill()
		} else if emitted == stopAfter {
			addedAtStop = added
			cancel()
		}
		ep.Recycle()
	})

	el.run(ctx, nil)

	requireStopAccounting(t, el, addedAtStop, addedAtStop, 0)
	if len(stream) == 0 {
		t.Fatal("the whole stream was added before the stop; the test stopped nothing")
	}
}

// TestRunReadsTheRingInBoundedBatches: the loop comes back to its select after
// maxReadyBatch records although more are waiting, and then goes on by itself.
func TestRunReadsTheRingInBoundedBatches(t *testing.T) {
	const n = maxReadyBatch // two records each
	el, pairs := newDrainHarness(t)
	el.ring = filledRing(t, syncPairStream(t, 0, n)).eventRing

	el.consumeReadyRing(context.Background(), pairs, nil)
	if el.numTracepoints != maxReadyBatch {
		t.Fatalf("one batch took %d records, want %d", el.numTracepoints, maxReadyBatch)
	}
	select {
	case <-el.ring.readyC():
	default:
		t.Fatal("the ring still holds records but is not marked ready")
	}
	el.consumeReadyRing(context.Background(), pairs, nil)
	el.consumeReadyRing(context.Background(), pairs, nil)
	if el.numTracepoints != 2*n {
		t.Fatalf("took %d records, want all %d", el.numTracepoints, 2*n)
	}
	if len(el.ring.awaited) != 1 {
		t.Fatal("the empty ring was not handed to the poll goroutine")
	}
}

func TestReadyRingStopsAtACancelledContext(t *testing.T) {
	el, pairs := newDrainHarness(t)
	el.ring = filledRing(t, syncPairStream(t, 0, 5)).eventRing
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	el.consumeReadyRing(ctx, pairs, nil)
	if el.numTracepoints != 0 {
		t.Fatalf("consumed %d records after the cancel; the stop's drain owns them", el.numTracepoints)
	}
}

// TestStopMarksARecordingLowerBoundWhenRecordsWereLeft: a TUI recording fed
// by the stopping session lacks the rows of every record the stop did not
// decode, so its totals are a lower bound. A stop that decoded everything
// leaves them exact.
func TestStopMarksARecordingLowerBoundWhenRecordsWereLeft(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(el *eventLoop)
		want  int
	}{
		{"everything decoded", func(*eventLoop) {}, 0},
		{"left in the kernel ring", func(el *eventLoop) { el.outputErr = errors.New("broken pipe") }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			el, pairs := newDrainHarness(t)
			counter := &samplingCounterStub{}
			el.SetRecordingSamplingCounter(counter)
			el.ring = filledRing(t, syncPairStream(t, 0, 4)).eventRing
			tc.setup(el)
			el.drainAtStop(nil, pairs, nil)
			if counter.lowerBound != tc.want {
				t.Fatalf("lower-bound marks = %d, want %d", counter.lowerBound, tc.want)
			}
		})
	}
}
