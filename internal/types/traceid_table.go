package types

// traceIDInfo is what the generated maps say about one trace ID.
type traceIDInfo struct {
	known      bool
	tracepoint string // "enter_openat"
	name       string // "openat"
	family     SyscallFamily
	noReturn   bool
}

// traceIDTable holds the generated maps as one array indexed by trace ID. The
// IDs are small (the kernel numbers its tracepoints from 1), and TraceId's
// methods are asked several times for every row, where an array access costs a
// fraction of a map lookup. The maps stay the generated source of truth.
var traceIDTable = buildTraceIDTable()

func buildTraceIDTable() []traceIDInfo {
	last := TraceId(0)
	for id := range traceId2String {
		last = max(last, id)
	}
	table := make([]traceIDInfo, last+1)
	for id, tracepoint := range traceId2String {
		family, ok := traceId2Family[id]
		if !ok {
			family = FamilyMisc
		}
		table[id] = traceIDInfo{
			known:      true,
			tracepoint: tracepoint,
			name:       traceId2Name[id],
			family:     family,
			noReturn:   noReturnTraceIds[id],
		}
	}
	return table
}

var unknownTraceID traceIDInfo

// info returns the table's entry of s, which is not to be written to; the one
// of an unknown ID has known unset.
func (s TraceId) info() *traceIDInfo {
	if int(s) >= len(traceIDTable) {
		return &unknownTraceID
	}
	return &traceIDTable[s]
}
