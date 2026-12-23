package internal

import (
	"fmt"
	"os"
	"time"

	"git.buetow.org/ior/internal/event"
)

// defaultStopDrainBudget bounds how long the event loop keeps decoding the
// records that were already waiting when the trace was stopped. A full ring of
// the default size decodes in a few hundred milliseconds; the budget matters
// for a much larger -mapSize and when the consumer behind the print callback
// is slow (a stalled stdout pipe, a saturated TUI), so that a stop can never
// hang on it. Records left when it runs out are counted, not silently lost
// (numLeftInKernelRing, numDiscardedAtStop).
const defaultStopDrainBudget = time.Second

// The stop-time drain of the ring waits for a record that a CPU is still
// writing, which takes nanoseconds; stopBusyBudget bounds the wait for the case
// that it does not, stopBusyStep is the pause between two looks.
const (
	stopBusyBudget = 50 * time.Millisecond
	stopBusyStep   = 50 * time.Microsecond
)

// stopDrainBudgetEnv is a test hook, not documented for users: a duration that
// replaces defaultStopDrainBudget, so an integration test can make a stop leave
// records in the kernel ring (TestStopAccountsForEveryRecord).
const stopDrainBudgetEnv = "IOR_TEST_STOP_DRAIN_BUDGET"

func (e *eventLoop) stopDrainDeadline() time.Time {
	budget := e.stopDrainBudget
	if hook, err := time.ParseDuration(os.Getenv(stopDrainBudgetEnv)); err == nil && hook > 0 {
		budget = hook
	}
	if budget <= 0 {
		budget = defaultStopDrainBudget
	}
	return time.Now().Add(budget)
}

// drainAtStop decodes the records that were waiting when ctx was cancelled and
// records what it could not get to.
//
// Why: the probes stay attached until the teardown, but nothing reads the ring
// after the loop. Returning at ctx.Done() alone would throw away what the
// kernel had already delivered, and those records were in neither
// "tracepoints" (decoded) nor "ring buffer drops" (kernel-side loss), so
// "drops: 0" would overstate completeness and the tail of a -plain / -parquet
// / -flamegraph trace would go missing whenever the consumer lagged (tasks tq2
// and us2).
//
// Only what is there at the stop is drained, not whatever the still-attached
// probes add meanwhile: the trace window ends at the stop, and a loop that
// chased a saturated producer would never finish. The drain also ends early
// when the time budget runs out or the -plain output already failed (its rows
// have nowhere to go).
//
// It runs on the event-loop goroutine, so the drain emits in stream order on
// the same goroutine as the running loop and, like it, leaves no pair pending
// when run returns.
func (e *eventLoop) drainAtStop(rawCh <-chan []byte, pairs chan *event.Pair, flush *flushTimer) {
	deadline := e.stopDrainDeadline()
	e.drainRingAtStop(deadline, pairs, flush)
	e.drainBacklogAtStop(rawCh, deadline, pairs, flush)
	// Rows of the trace window are missing from a TUI recording that is
	// still being fed by this session, so its totals are a lower bound, as
	// the raw modes' are (samplingResult). This reaches the recording only
	// when the trace ended by itself (the target's exit, -duration) with the
	// session still current. A stop the user asked for retires the session
	// first, which drops this mark at the session gate; that path has
	// already marked the recording itself, because the loop was still
	// running (flushSessionForRecording in internal/tui).
	if e.numDiscardedAtStop > 0 || e.numLeftInKernelRing > 0 {
		e.markRecordingLowerBound()
	}
}

// drainRingAtStop is drainAtStop for the kernel ring. The producer position
// at the stop bounds it: every record reserved until then is before it. The
// loop is the ring's only consumer, so a record is either decoded here (or
// before) or counted as left in the ring, and the figures add up exactly
// (task f23).
//
// A record that is still being written is waited for, because the ones other
// CPUs committed behind it cannot be read past it. One that stays busy for
// stopBusyBudget is given up, and those behind it - a handful, committed in the
// instant of the stop - are then in no figure.
func (e *eventLoop) drainRingAtStop(deadline time.Time, pairs chan *event.Pair, flush *flushTimer) {
	if e.ring == nil {
		return
	}
	end := e.ring.produced()
	busyBy := time.Now().Add(stopBusyBudget)
	for e.ring.pos < end && e.outputErr == nil && time.Now().Before(deadline) {
		raw, ok := e.ring.next()
		if ok {
			e.consumeRaw(raw, pairs, flush)
			continue
		}
		if e.ring.pos < end { // busy, or the rest were discarded records
			if !time.Now().Before(busyBy) {
				break
			}
			time.Sleep(stopBusyStep)
		}
	}
	e.countLeftInKernelRing(e.ring.countUpTo(end))
}

// countLeftInKernelRing records what the stop-time drain left in the kernel
// ring buffer, so that "drops: 0" does not read as a complete trace.
func (e *eventLoop) countLeftInKernelRing(records uint64) {
	if records == 0 {
		return
	}
	e.numLeftInKernelRing += uint(records)
	e.notifyWarningOrLog(fmt.Sprintf(
		"%d records were still in the kernel ring buffer when the trace stopped and were not decoded: %s",
		records, stopDrainEndReason(e.outputErr != nil),
	))
}

// stopDrainEndReason says why the stop-time drain left records behind.
func stopDrainEndReason(outputFailed bool) string {
	if outputFailed {
		return "the output had already failed"
	}
	return "the stop-time drain ran out of time"
}

// leftInKernelRingStatLine renders the end-of-run "left in the kernel ring
// buffer" line, empty when the stop left nothing there. These records appear in
// none of "tracepoints", "ring buffer drops" and "discarded at stop".
func (e *eventLoop) leftInKernelRingStatLine() string {
	if e.numLeftInKernelRing == 0 {
		return ""
	}
	return fmt.Sprintf(
		"\trecords left in the kernel ring buffer at stop: %d (not decoded when the trace stopped; "+
			"not counted in tracepoints, ring buffer drops or discarded at stop)\n",
		e.numLeftInKernelRing,
	)
}

// drainBacklogAtStop is drainAtStop for rawCh, the source tests feed. The
// snapshot len(rawCh) bounds it; the undecoded remainder is added to
// numDiscardedAtStop and reported by stats().
func (e *eventLoop) drainBacklogAtStop(rawCh <-chan []byte, deadline time.Time, pairs chan *event.Pair, flush *flushTimer) {
	backlog := len(rawCh)
	left := backlog - e.decodeBacklog(rawCh, backlog, deadline, pairs, flush)
	if left > 0 {
		e.numDiscardedAtStop += uint(left)
		e.notifyWarningOrLog(discardedAtStopWarning(left, e.outputErr != nil))
	}
}

// decodeBacklog consumes up to backlog records from rawCh, until the deadline
// or a failed output, and reports how many of the backlog are accounted for:
// the records it took, or the whole backlog when rawCh turned out closed or
// empty early (someone else took the rest, so none of it is left to discard).
func (e *eventLoop) decodeBacklog(rawCh <-chan []byte, backlog int, deadline time.Time, pairs chan *event.Pair, flush *flushTimer) int {
	taken := 0
	for taken < backlog && e.outputErr == nil && time.Now().Before(deadline) {
		select {
		case raw, ok := <-rawCh:
			if !ok {
				return backlog // closed and emptied early
			}
			taken++
			e.consumeRaw(raw, pairs, flush)
		default:
			return backlog // emptied by someone else
		}
	}
	return taken
}

// discardedAtStopWarning words the warning for records the stop drain could
// not decode. It goes through notifyWarningOrLog because it reports lost data.
func discardedAtStopWarning(left int, outputFailed bool) string {
	return fmt.Sprintf("%d buffered records were discarded at stop: %s", left, stopDrainEndReason(outputFailed))
}

// discardedAtStopStatLine renders the end-of-run "discarded at stop" line. It
// is empty on a run that decoded its whole backlog, like outputLossStatLine.
// These records reached userspace but were never decoded, so they appear in
// neither "tracepoints" nor "ring buffer drops"; without this line a
// "drops: 0" run would read as complete.
func (e *eventLoop) discardedAtStopStatLine() string {
	if e.numDiscardedAtStop == 0 {
		return ""
	}
	return fmt.Sprintf(
		"\trecords discarded at stop: %d (delivered but not decoded; not counted in tracepoints or ring buffer drops)\n",
		e.numDiscardedAtStop,
	)
}
