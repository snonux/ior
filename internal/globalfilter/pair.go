package globalfilter

import (
	"git.buetow.org/ior/internal/event"
	"git.buetow.org/ior/internal/file"
)

// MatchPair is the package-level form of Filter.MatchPair, kept for callers
// that hold the filter and pair as separate values.
func MatchPair(filter Filter, pair *event.Pair) bool {
	return filter.MatchPair(pair)
}

type pairCandidate struct {
	pair *event.Pair
}

func (p pairCandidate) OldFileValue() string {
	if p.pair == nil {
		return ""
	}
	// The rename-like kinds carry their source path here (Pair.Oldname);
	// every other kind leaves it empty, where the file dimension of Matches
	// is exactly its single-name behaviour.
	return p.pair.Oldname
}

func (p pairCandidate) SyscallValue() string {
	if p.pair == nil || p.pair.EnterEv == nil {
		return ""
	}
	return p.pair.EnterEv.GetTraceId().Name()
}

func (p pairCandidate) FamilyValue() string {
	if p.pair == nil || p.pair.EnterEv == nil {
		return ""
	}
	return string(p.pair.EnterEv.GetTraceId().Family())
}

func (p pairCandidate) CommValue() string {
	if p.pair == nil {
		return ""
	}
	return p.pair.Comm
}

func (p pairCandidate) FileValue() string {
	if p.pair == nil || p.pair.File == nil {
		return ""
	}
	return p.pair.File.Name()
}

func (p pairCandidate) OpenFlagsValue() file.Flags {
	if p.pair == nil {
		return file.UnknownFlags
	}
	return p.pair.OpenFlags()
}

func (p pairCandidate) PIDValue() uint32 {
	if p.pair == nil || p.pair.EnterEv == nil {
		return 0
	}
	return p.pair.EnterEv.GetPid()
}

func (p pairCandidate) TIDValue() uint32 {
	if p.pair == nil || p.pair.EnterEv == nil {
		return 0
	}
	return p.pair.EnterEv.GetTid()
}

func (p pairCandidate) FDValue() int32 {
	if p.pair == nil {
		return -1
	}
	fd, ok := p.pair.FileDescriptor()
	if !ok {
		return -1
	}
	return fd
}

func (p pairCandidate) LatencyValue() uint64 {
	if p.pair == nil {
		return 0
	}
	return p.pair.Duration
}

func (p pairCandidate) GapValue() uint64 {
	if p.pair == nil {
		return 0
	}
	return p.pair.DurationToPrev
}

func (p pairCandidate) BytesValue() uint64 {
	if p.pair == nil {
		return 0
	}
	return p.pair.Bytes
}

func (p pairCandidate) ReturnValue() int64 {
	if p.pair == nil {
		return 0
	}
	// Match on the ret-carrying interface so filters on ret/error also see the
	// kind-specific exits (accept/accept4, pipe/pipe2, socketpair,
	// eventfd/pidfd), not just the generic *types.RetEvent.
	retEvent, ok := p.pair.ExitEv.(event.RetCarrier)
	if !ok {
		return 0
	}
	return retEvent.GetRet()
}

func (p pairCandidate) ErrorValue() bool {
	return event.IsErrorRet(p.ReturnValue())
}

// NoReturnValue reports a noreturn pair (event.Pair.NoReturn): its Duration
// and the absent ret of its synthetic exit are not an outcome, so the outcome
// predicates reject it (Filter.matchesOutcome).
func (p pairCandidate) NoReturnValue() bool {
	return p.pair != nil && p.pair.NoReturn
}
