package types

import "testing"

// The table must answer exactly as the generated maps it is built from.
func TestTraceIDTableAgreesWithTheGeneratedMaps(t *testing.T) {
	if len(traceId2Name) != len(traceId2String) || len(traceId2Family) != len(traceId2String) {
		t.Fatalf("the generated maps differ in size: %d names, %d families, %d tracepoints",
			len(traceId2Name), len(traceId2Family), len(traceId2String))
	}
	for id := range TraceId(len(traceIDTable)) + 10 {
		tracepoint, known := traceId2String[id]
		if !known {
			if id.Name() != id.String() || id.Family() != FamilyMisc || id.NoReturn() {
				t.Fatalf("unknown trace ID %d: %q, %q, %q, %v", id, id.String(), id.Name(), id.Family(), id.NoReturn())
			}
			continue
		}
		if id.String() != tracepoint || id.Name() != traceId2Name[id] ||
			id.Family() != traceId2Family[id] || id.NoReturn() != noReturnTraceIds[id] {
			t.Fatalf("trace ID %d (%s) differs from the maps: %q, %q, %q, %v",
				id, tracepoint, id.String(), id.Name(), id.Family(), id.NoReturn())
		}
	}
	if got := TraceId(1<<32 - 1).String(); got != "unknown_trace_id_4294967295" {
		t.Fatalf("the largest trace ID renders as %q", got)
	}
}
