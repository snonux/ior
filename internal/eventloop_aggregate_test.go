package internal

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"git.buetow.org/ior/internal/event"
	"git.buetow.org/ior/internal/flags"
	"git.buetow.org/ior/internal/globalfilter"
	"git.buetow.org/ior/internal/statsengine"
	"git.buetow.org/ior/internal/types"
)

type aggregateSourceStub struct {
	mu   sync.Mutex
	rows [][]statsengine.SyscallAggregate
	err  error
}

func (s *aggregateSourceStub) Drain() ([]statsengine.SyscallAggregate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if len(s.rows) == 0 {
		return nil, nil
	}
	next := s.rows[0]
	s.rows = s.rows[1:]
	return next, nil
}

type aggregateSinkStub struct {
	mu   sync.Mutex
	rows []statsengine.SyscallAggregate
}

func (s *aggregateSinkStub) IngestSyscallAggregates(rows []statsengine.SyscallAggregate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, rows...)
}

// periodAwareSinkStub is an aggregate sink that also records the drain
// period the event loop reports to it.
type periodAwareSinkStub struct {
	aggregateSinkStub
	periods []time.Duration
}

func (s *periodAwareSinkStub) SetAggregateDrainPeriod(period time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.periods = append(s.periods, period)
}

// The drain loop must report its configured period to a sink that wants it
// (statsengine.Engine bounds its latency-series spread with it), once and
// before any batch; a plain sink without the setter keeps working.
func TestStartAggregateDrainLoopReportsDrainPeriod(t *testing.T) {
	sink := &periodAwareSinkStub{}
	el := &eventLoop{
		cfg:           eventLoopConfig{aggregateDrainEvery: 3 * time.Second},
		aggregateSrc:  &aggregateSourceStub{},
		aggregateSink: sink,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.periods) != 1 || sink.periods[0] != 3*time.Second {
		t.Fatalf("reported periods = %v, want [3s]", sink.periods)
	}
}

// statsengine.Engine must keep satisfying the optional setter, or the wiring
// above silently stops reaching it.
var _ aggregateDrainPeriodSetter = (*statsengine.Engine)(nil)

func TestAggregateDrainerTickFiltersAggregateIngestTraceIDs(t *testing.T) {
	drainer := newAggregateDrainer(
		&aggregateSourceStub{
			rows: [][]statsengine.SyscallAggregate{{
				{TraceID: types.SYS_ENTER_FUTEX, Count: 2},
				{TraceID: types.SYS_ENTER_CLOCK_GETTIME, Count: 5},
			}},
		},
		map[types.TraceId]struct{}{
			types.SYS_ENTER_FUTEX: {},
		},
		kernelProcessScope{},
		func() globalfilter.Filter { return globalfilter.Filter{} },
	)

	got := drainer.Tick()
	if got.warning != "" {
		t.Fatalf("warning = %q, want empty", got.warning)
	}
	if len(got.rows) != 1 {
		t.Fatalf("filtered rows len = %d, want 1", len(got.rows))
	}
	if got.rows[0].TraceID != types.SYS_ENTER_FUTEX {
		t.Fatalf("filtered trace id = %v, want %v", got.rows[0].TraceID, types.SYS_ENTER_FUTEX)
	}
}

func TestAggregateDrainerTickGatesWhenUnsupportedFilterActive(t *testing.T) {
	drainer := newAggregateDrainer(
		&aggregateSourceStub{
			rows: [][]statsengine.SyscallAggregate{{
				{TraceID: types.SYS_ENTER_FUTEX, Count: 2},
			}},
		},
		map[types.TraceId]struct{}{
			types.SYS_ENTER_FUTEX: {},
		},
		kernelProcessScope{},
		func() globalfilter.Filter {
			return globalfilter.Filter{
				Comm: &globalfilter.StringFilter{Pattern: "ioworkload"},
			}
		},
	)

	got := drainer.Tick()
	if got.warning != "" {
		t.Fatalf("warning = %q, want empty", got.warning)
	}
	if len(got.rows) != 0 {
		t.Fatalf("expected no rows when comm filter is active, got %+v", got.rows)
	}
}

func TestAggregateDrainerTickRejectsRowsWithoutAggregateIngestTraceIDs(t *testing.T) {
	drainer := newAggregateDrainer(
		&aggregateSourceStub{
			rows: [][]statsengine.SyscallAggregate{{
				{TraceID: types.SYS_ENTER_FUTEX, Count: 2},
			}},
		},
		nil,
		kernelProcessScope{},
		func() globalfilter.Filter { return globalfilter.Filter{} },
	)

	got := drainer.Tick()
	if got.warning != "" {
		t.Fatalf("warning = %q, want empty", got.warning)
	}
	if len(got.rows) != 0 {
		t.Fatalf("expected no rows without aggregate ingest trace IDs, got %+v", got.rows)
	}
}

func TestAggregateDrainerTickRejectsPIDAndTIDFilters(t *testing.T) {
	tests := []struct {
		name   string
		filter globalfilter.Filter
	}{
		{name: "pid", filter: globalfilter.Filter{PID: globalfilter.NewEqFilter(42)}},
		{name: "tid", filter: globalfilter.Filter{TID: globalfilter.NewEqFilter(43)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			drainer := newAggregateDrainer(
				&aggregateSourceStub{
					rows: [][]statsengine.SyscallAggregate{{
						{TraceID: types.SYS_ENTER_FUTEX, Count: 2},
					}},
				},
				map[types.TraceId]struct{}{
					types.SYS_ENTER_FUTEX: {},
				},
				kernelProcessScope{},
				func() globalfilter.Filter { return tt.filter },
			)

			got := drainer.Tick()
			if got.warning != "" {
				t.Fatalf("warning = %q, want empty", got.warning)
			}
			if len(got.rows) != 0 {
				t.Fatalf("expected no aggregate rows with %s filter, got %+v", tt.name, got.rows)
			}
		})
	}
}

func TestAggregateDrainerTickReturnsDrainWarning(t *testing.T) {
	drainer := newAggregateDrainer(
		&aggregateSourceStub{err: errors.New("boom")},
		map[types.TraceId]struct{}{
			types.SYS_ENTER_FUTEX: {},
		},
		kernelProcessScope{},
		func() globalfilter.Filter { return globalfilter.Filter{} },
	)

	got := drainer.Tick()
	if len(got.rows) != 0 {
		t.Fatalf("rows len = %d, want 0", len(got.rows))
	}
	if got.warning != "syscall aggregate drain failed: boom" {
		t.Fatalf("warning = %q, want drain failure", got.warning)
	}
}

func TestStartAggregateDrainLoopFinalFlushesOnStop(t *testing.T) {
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{
			{{TraceID: types.SYS_ENTER_FUTEX, Count: 2}},
		},
	}
	sink := &aggregateSinkStub{}
	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: 5 * time.Second,
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: sink,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	time.Sleep(2 * time.Millisecond)
	cancel()
	stop()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.rows) != 1 {
		t.Fatalf("final flush rows len = %d, want 1", len(sink.rows))
	}
	if sink.rows[0].TraceID != types.SYS_ENTER_FUTEX || sink.rows[0].Count != 2 {
		t.Fatalf("final flush row = %+v, want futex count=2", sink.rows[0])
	}
}

// TestAggregateEndToEndDrainIntoStatsEngine verifies that aggregate rows flow
// from the source stub through the drainer, past filter gating, into a real
// statsengine.Engine and appear in the resulting snapshot. This covers the
// full ingestion path that individual unit tests cannot: decode -> filter ->
// IngestSyscallAggregates -> Snapshot.
func TestAggregateEndToEndDrainIntoStatsEngine(t *testing.T) {
	engine := statsengine.NewEngine(statsengine.DefaultTopN)
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{{
			{
				TraceID:        types.SYS_ENTER_FUTEX,
				Count:          5,
				Errors:         1,
				TotalLatencyNs: 500,
				MinLatencyNs:   50,
				MaxLatencyNs:   200,
				LatencyHistogramNs: [8]uint64{
					0, 2, 3, 0, 0, 0, 0, 0,
				},
			},
		}},
	}

	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: 5 * time.Second,
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	el.SetFilter(globalfilter.Filter{})

	// Run the drain loop and immediately stop so the final flush fires.
	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}
	if snap.TotalSyscalls != 5 {
		t.Fatalf("TotalSyscalls = %d, want 5", snap.TotalSyscalls)
	}
	if snap.TotalErrors != 1 {
		t.Fatalf("TotalErrors = %d, want 1", snap.TotalErrors)
	}

	// Verify the per-syscall row for futex exists with correct counts.
	futexRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_FUTEX)
	if futexRow.Count != 5 {
		t.Fatalf("futex Count = %d, want 5", futexRow.Count)
	}
	if futexRow.Errors != 1 {
		t.Fatalf("futex Errors = %d, want 1", futexRow.Errors)
	}
	if futexRow.TotalLatencyNs != 500 {
		t.Fatalf("futex TotalLatencyNs = %d, want 500", futexRow.TotalLatencyNs)
	}
	if futexRow.LatencyMinNs != 50 {
		t.Fatalf("futex LatencyMinNs = %d, want 50", futexRow.LatencyMinNs)
	}
	if futexRow.LatencyMaxNs != 200 {
		t.Fatalf("futex LatencyMaxNs = %d, want 200", futexRow.LatencyMaxNs)
	}

	// Verify the latency histogram received the bucket counts.
	if snap.LatencyHistogram.Total != 5 {
		t.Fatalf("LatencyHistogram.Total = %d, want 5", snap.LatencyHistogram.Total)
	}
}

// TestAggregateEndToEndMultipleDrainTicksAccumulate verifies that successive
// drain ticks from separate source batches accumulate into the statsengine
// correctly, ensuring the periodic drain loop handles multiple rounds.
func TestAggregateEndToEndMultipleDrainTicksAccumulate(t *testing.T) {
	engine := statsengine.NewEngine(statsengine.DefaultTopN)
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{
			{{TraceID: types.SYS_ENTER_FUTEX, Count: 3, TotalLatencyNs: 300, MinLatencyNs: 100, MaxLatencyNs: 100}},
			{{TraceID: types.SYS_ENTER_FUTEX, Count: 7, TotalLatencyNs: 700, MinLatencyNs: 50, MaxLatencyNs: 200}},
		},
	}

	// Use a short drain interval so the ticker fires for both batches.
	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: time.Millisecond,
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	// Allow enough time for both tick rounds to fire.
	time.Sleep(10 * time.Millisecond)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}
	if snap.TotalSyscalls != 10 {
		t.Fatalf("TotalSyscalls = %d, want 10 (3+7)", snap.TotalSyscalls)
	}

	futexRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_FUTEX)
	if futexRow.Count != 10 {
		t.Fatalf("futex Count = %d, want 10", futexRow.Count)
	}
	// Min should reflect the lowest across both batches (50).
	if futexRow.LatencyMinNs != 50 {
		t.Fatalf("futex LatencyMinNs = %d, want 50", futexRow.LatencyMinNs)
	}
	// Max should reflect the highest across both batches (200).
	if futexRow.LatencyMaxNs != 200 {
		t.Fatalf("futex LatencyMaxNs = %d, want 200", futexRow.LatencyMaxNs)
	}
}

// TestAggregateEndToEndNonDesignatedSyscallsFiltered verifies that only
// aggregate-only designated trace IDs reach the statsengine. A source emitting
// rows for both futex (designated) and clock_gettime (not designated) should
// only produce a futex row in the snapshot.
func TestAggregateEndToEndNonDesignatedSyscallsFiltered(t *testing.T) {
	engine := statsengine.NewEngine(statsengine.DefaultTopN)
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{{
			{TraceID: types.SYS_ENTER_FUTEX, Count: 4, TotalLatencyNs: 400, MinLatencyNs: 100, MaxLatencyNs: 100},
			{TraceID: types.SYS_ENTER_CLOCK_GETTIME, Count: 8, TotalLatencyNs: 800, MinLatencyNs: 100, MaxLatencyNs: 100},
		}},
	}

	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: 5 * time.Second,
			// Only futex is aggregate-only; clock_gettime should be dropped.
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}
	if snap.TotalSyscalls != 4 {
		t.Fatalf("TotalSyscalls = %d, want 4 (only futex)", snap.TotalSyscalls)
	}

	// Futex should be present.
	futexRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_FUTEX)
	if futexRow.Count != 4 {
		t.Fatalf("futex Count = %d, want 4", futexRow.Count)
	}

	// clock_gettime should be absent.
	for _, row := range snap.Syscalls() {
		if row.TraceID == types.SYS_ENTER_CLOCK_GETTIME {
			t.Fatalf("clock_gettime should not appear in snapshot, got %+v", row)
		}
	}
}

// TestAggregateEndToEndFilterGateBlocksIngestion verifies that when an
// unsupported filter (e.g. comm filter) is active, aggregate rows never
// reach the statsengine even though the source emits data.
func TestAggregateEndToEndFilterGateBlocksIngestion(t *testing.T) {
	engine := statsengine.NewEngine(statsengine.DefaultTopN)
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{{
			{TraceID: types.SYS_ENTER_FUTEX, Count: 10, TotalLatencyNs: 1000, MinLatencyNs: 100, MaxLatencyNs: 100},
		}},
	}

	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: 5 * time.Second,
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	// Set a comm filter that blocks aggregate ingestion.
	el.SetFilter(globalfilter.Filter{
		Comm: &globalfilter.StringFilter{Pattern: "myapp"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}
	if snap.TotalSyscalls != 0 {
		t.Fatalf("TotalSyscalls = %d, want 0 (comm filter should block aggregates)", snap.TotalSyscalls)
	}
	if len(snap.Syscalls()) != 0 {
		t.Fatalf("expected no syscall rows with comm filter active, got %d", len(snap.Syscalls()))
	}
}

// TestAggregateEndToEndSyscallRowPopulated verifies that aggregate-only
// ingestion via the drain loop populates the per-syscall snapshot rows for
// the designated trace IDs.
func TestAggregateEndToEndSyscallRowPopulated(t *testing.T) {
	engine := statsengine.NewEngine(statsengine.DefaultTopN)
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{{
			{
				TraceID:        types.SYS_ENTER_FUTEX,
				Count:          6,
				TotalLatencyNs: 600,
				MinLatencyNs:   50,
				MaxLatencyNs:   200,
			},
		}},
	}

	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery: 5 * time.Second,
			aggregateIngestTraceIDs: map[types.TraceId]struct{}{
				types.SYS_ENTER_FUTEX: {},
			},
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}

	// Futex was drained as an aggregate; verify its per-syscall row is
	// populated with the drained counts and latency totals.
	futexRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_FUTEX)
	if futexRow.Count != 6 {
		t.Fatalf("futex Count = %d, want 6", futexRow.Count)
	}
	if futexRow.TotalLatencyNs != 600 {
		t.Fatalf("futex TotalLatencyNs = %d, want 600", futexRow.TotalLatencyNs)
	}
}

// findSyscallSnapshot locates a SyscallSnapshot by trace ID and fails the test
// if no matching row exists.
func findSyscallSnapshot(t *testing.T, rows []statsengine.SyscallSnapshot, id types.TraceId) statsengine.SyscallSnapshot {
	t.Helper()
	for _, row := range rows {
		if row.TraceID == id {
			return row
		}
	}
	t.Fatalf("no syscall snapshot row for trace ID %v", id)
	return statsengine.SyscallSnapshot{}
}

// TestSampledSyscallTotalsMatchTrueInvocationCount is the regression test for
// the sampled 1-in-N under-report: a syscall traced at rate N used to be
// counted only through its emitted 1/N pairs because the drainer discarded
// every aggregate row that was not aggregate-only, so its totals were roughly
// N times too small.
//
// The kernel now aggregates exactly the events it does not emit
// (ior_on_syscall_exit, internal/c/filter.c), so the two paths partition the
// invocations. This test replays that partition for 12 nanosleep calls at
// rate 4: 3 emitted pairs go through per-event ingestion and the remaining 9
// arrive as a kernel aggregate row. The reported count must be the true 12 —
// not 3 (the old under-report) and not 21 (double counting).
//
// A fully traced (rate 1) syscall is asserted unchanged in the same run: read
// is counted only through its 8 emitted pairs, and a stray read aggregate row
// (as a version-skewed BPF object could produce) must be dropped by the
// ingest gate rather than doubling the count.
func TestSampledSyscallTotalsMatchTrueInvocationCount(t *testing.T) {
	const (
		nanosleepTotal    = 12
		nanosleepRate     = 4
		nanosleepEmitted  = nanosleepTotal / nanosleepRate
		nanosleepDropped  = nanosleepTotal - nanosleepEmitted
		perEventLatencyNs = 100
		readTotal         = 8
	)

	cfg := flags.NewFlags()
	cfg.SyscallSamplingRates["nanosleep"] = nanosleepRate
	cfg.SyscallSamplingRates["read"] = 1

	engine := statsengine.NewEngine(statsengine.DefaultTopN)

	// Per-event path: only the emitted pairs reach userspace.
	for i := 0; i < nanosleepEmitted; i++ {
		engine.Ingest(newAggregateTestPair(types.SYS_ENTER_NANOSLEEP, perEventLatencyNs))
	}
	for i := 0; i < readTotal; i++ {
		engine.Ingest(newAggregateTestPair(types.SYS_ENTER_READ, perEventLatencyNs))
	}

	// Kernel path: the non-emitted nanosleep calls, plus a read row that must
	// not be ingested.
	src := &aggregateSourceStub{
		rows: [][]statsengine.SyscallAggregate{{
			{
				TraceID:        types.SYS_ENTER_NANOSLEEP,
				Count:          nanosleepDropped,
				TotalLatencyNs: nanosleepDropped * perEventLatencyNs,
				MinLatencyNs:   perEventLatencyNs,
				MaxLatencyNs:   perEventLatencyNs,
			},
			{
				TraceID:        types.SYS_ENTER_READ,
				Count:          readTotal,
				TotalLatencyNs: readTotal * perEventLatencyNs,
			},
		}},
	}

	el := &eventLoop{
		cfg: eventLoopConfig{
			aggregateDrainEvery:     5 * time.Second,
			aggregateIngestTraceIDs: buildAggregateIngestTraceIDs(cfg),
		},
		aggregateSrc:  src,
		aggregateSink: engine,
	}
	el.SetFilter(globalfilter.Filter{})

	ctx, cancel := context.WithCancel(context.Background())
	stop := el.startAggregateDrainLoop(ctx)
	cancel()
	stop()

	snap, err := engine.Snapshot()
	if err != nil {
		t.Fatalf("snapshot error: %v", err)
	}

	nanosleepRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_NANOSLEEP)
	if nanosleepRow.Count != nanosleepTotal {
		t.Fatalf("nanosleep Count = %d, want %d (sampled 1-in-%d must report the true count)",
			nanosleepRow.Count, nanosleepTotal, nanosleepRate)
	}
	if want := uint64(nanosleepTotal * perEventLatencyNs); nanosleepRow.TotalLatencyNs != want {
		t.Fatalf("nanosleep TotalLatencyNs = %d, want %d", nanosleepRow.TotalLatencyNs, want)
	}

	readRow := findSyscallSnapshot(t, snap.Syscalls(), types.SYS_ENTER_READ)
	if readRow.Count != readTotal {
		t.Fatalf("read Count = %d, want %d (rate 1 syscalls are counted per event only)", readRow.Count, readTotal)
	}

	if want := uint64(nanosleepTotal + readTotal); snap.TotalSyscalls != want {
		t.Fatalf("TotalSyscalls = %d, want %d", snap.TotalSyscalls, want)
	}
}

// newAggregateTestPair builds a minimal enter/exit pair for stats-engine
// ingestion: trace ID and duration are all the count/latency assertions need.
func newAggregateTestPair(traceID types.TraceId, durationNs uint64) *event.Pair {
	return &event.Pair{
		EnterEv:  &types.RetEvent{TraceId: traceID, Pid: 1},
		ExitEv:   &types.RetEvent{TraceId: traceID, Pid: 1},
		Duration: durationNs,
	}
}
