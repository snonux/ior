package file

import (
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The filter works on Set, users read String: both must name the same flags
// for every combination of the named bits.
func TestFlagSetNamesAgreeWithString(t *testing.T) {
	words := []Flags{0, unix.O_PATH, unix.O_PATH | syscall.O_CLOEXEC, syscall.O_ACCMODE}
	for _, a := range flagsToHuman {
		for _, b := range flagsToHuman {
			for _, c := range flagsToHuman {
				words = append(words, Flags(a.value|b.value|c.value))
			}
		}
	}
	for _, word := range words {
		if got, want := strings.Join(word.Set().Names(), "|"), word.String(); got != want {
			t.Fatalf("Set(%#x) = %q, String = %q", int32(word), got, want)
		}
	}
	if UnknownFlags.Set() != 0 {
		t.Fatalf("unknown flags have names: %v", UnknownFlags.Set().Names())
	}
}

func TestParseFlagName(t *testing.T) {
	for _, name := range FlagNames() {
		set, err := ParseFlagName(name)
		if err != nil || len(set.Names()) != 1 || set.Names()[0] != name {
			t.Errorf("ParseFlagName(%q) = %v, %v", name, set.Names(), err)
		}
	}
	for in, want := range map[string]string{"creat": "O_CREAT", " o_Rdonly ": "O_RDONLY", "O_NDELAY": "O_NONBLOCK"} {
		if set, err := ParseFlagName(in); err != nil || strings.Join(set.Names(), ",") != want {
			t.Errorf("ParseFlagName(%q) = %v, %v; want %s", in, set.Names(), err, want)
		}
	}
	for _, in := range []string{"", "O_", "O_NONE", "O_CRAET"} {
		if _, err := ParseFlagName(in); err == nil {
			t.Errorf("ParseFlagName(%q) succeeded", in)
		}
	}
}
