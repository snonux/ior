package globalfilter

import (
	"syscall"
	"testing"

	"git.buetow.org/ior/internal/event"
	"git.buetow.org/ior/internal/file"
	"git.buetow.org/ior/internal/types"

	"golang.org/x/sys/unix"
)

func TestParseFlagsFilter(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		" , ":                     "",
		"creat":                   "O_CREAT",
		"O_CREAT|O_WRONLY":        "O_WRONLY,O_CREAT",
		"rdwr, !cloexec":          "O_RDWR,!O_CLOEXEC",
		"!O_RDONLY":               "!O_RDONLY",
		"O_TMPFILE,O_RDWR,!creat": "O_RDWR,O_TMPFILE,!O_CREAT",
	} {
		got, err := ParseFlagsFilter(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseFlagsFilter(%q) = %q, %v; want %q", in, got, err, want)
			continue
		}
		again, err := ParseFlagsFilter(got.String())
		if err != nil || !sameFilter(got, again) {
			t.Errorf("%q does not round-trip: %v, %v", got, again, err)
		}
	}
	for _, in := range []string{"O_CRAET", "!", "creat,!creat", "rdonly,wronly", "wronly,rdwr", "sync,dsync", "path,rdonly"} {
		if got, err := ParseFlagsFilter(in); err == nil {
			t.Errorf("ParseFlagsFilter(%q) = %q, want an error", in, got)
		}
	}
}

func TestOpenFlagsFilterMatches(t *testing.T) {
	tests := []struct {
		filter string
		flags  file.Flags
		want   bool
	}{
		{"wronly,creat", syscall.O_WRONLY | syscall.O_CREAT | syscall.O_CLOEXEC, true},
		{"wronly,creat", syscall.O_WRONLY, false},
		{"rdonly", syscall.O_CLOEXEC, true},
		{"rdonly", syscall.O_RDWR, false},
		{"rdonly", unix.O_PATH, false},
		{"!rdonly", syscall.O_RDWR, true},
		{"!cloexec", 0, true},
		{"!cloexec", syscall.O_CLOEXEC, false},
		{"dsync", syscall.O_SYNC, false},
		{"directory", unix.O_TMPFILE, false},
		{"rdonly", file.UnknownFlags, false},
		{"!cloexec", file.UnknownFlags, false},
	}
	for _, tt := range tests {
		ff, err := ParseFlagsFilter(tt.filter)
		if err != nil {
			t.Fatal(err)
		}
		filter := Filter{OpenFlags: ff}
		candidate := testCandidate()
		candidate.flags = tt.flags
		if got := filter.Matches(candidate); got != tt.want {
			t.Errorf("%q matches %v = %v, want %v", tt.filter, tt.flags, got, tt.want)
		}
		if !filter.IsActive() {
			t.Errorf("%q is not active", tt.filter)
		}
	}
	empty := Filter{OpenFlags: &FlagsFilter{}}
	if empty.IsActive() || !empty.Matches(testCandidate()) {
		t.Error("an empty flags filter must be inactive and match everything")
	}
}

// A failed open has no descriptor, so it is judged by the flags it asked for;
// a pair with neither must not pass as O_RDONLY (the zero word).
func TestMatchPairOpenFlagsOfPairsWithoutDescriptor(t *testing.T) {
	path := file.NewPathname([]byte("/tmp/x"))
	tests := []struct {
		name  string
		enter event.Event
		file  file.File
		want  file.Flags
	}{
		{"failed open", &types.OpenEvent{TraceId: types.SYS_ENTER_OPENAT, Flags: syscall.O_RDWR | syscall.O_EXCL}, path, syscall.O_RDWR | syscall.O_EXCL},
		{"failed open_tree", &types.OpenEvent{TraceId: types.SYS_ENTER_OPEN_TREE, Flags: 1}, path, unix.O_PATH},
		{"failed creat", &types.PathEvent{TraceId: types.SYS_ENTER_CREAT}, path, syscall.O_CREAT | syscall.O_WRONLY | syscall.O_TRUNC},
		{"failed open_by_handle_at", &types.OpenByHandleAtEvent{TraceId: types.SYS_ENTER_OPEN_BY_HANDLE_AT, Flags: syscall.O_WRONLY}, path, syscall.O_WRONLY},
		{"unlink", &types.PathEvent{TraceId: types.SYS_ENTER_UNLINK}, path, file.UnknownFlags},
		{"no file", &types.NullEvent{TraceId: types.SYS_ENTER_SYNC}, nil, file.UnknownFlags},
	}
	for _, tt := range tests {
		pair := &event.Pair{EnterEv: tt.enter, File: tt.file}
		if got := pair.OpenFlags(); got != tt.want {
			t.Errorf("%s: OpenFlags = %v, want %v", tt.name, got, tt.want)
		}
		wantMatch := tt.want != file.UnknownFlags
		if got := MatchPair(Filter{OpenFlags: &FlagsFilter{Require: tt.want.Set(), Exclude: file.Flags(syscall.O_APPEND).Set()}}, pair); got != wantMatch {
			t.Errorf("%s: MatchPair = %v, want %v", tt.name, got, wantMatch)
		}
	}
}
